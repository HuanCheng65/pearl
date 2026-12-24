//! The resident path layer from DESIGN §5.0.
//!
//! Punching finds *a* path. This keeps looking after that: it heartbeats the
//! one in use, keeps probing the alternatives, moves the peer's traffic to a
//! better path when one proves itself, and falls back the moment the active one
//! stops answering.
//!
//! Every switch happens underneath QUIC. The magic socket gives each peer one
//! virtual address and rewrites it to whichever real address this layer has
//! chosen, so a change of path is not a connection migration: the QUIC
//! connection, its streams and the game's TCP sockets all live through it. What
//! does carry across is the sender's congestion and RTT state, which is why a
//! switch is measured — see [`PathUpdate::Active::stale_state`].
//!
//! Two rules keep the choice stable rather than twitchy:
//!
//! * A *better* path has to answer several consecutive probes before it takes
//!   over, so one lucky reply on a flaky path cannot move a working game onto
//!   it.
//! * A *failed* active path is replaced immediately, with no confirmation at
//!   all. Waiting to be sure would spend the wait disconnected.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until, timeout};

use crate::frame::{FrameKind, ProbeFrame};
use crate::identity::NodeId;
use crate::magicsock::{InboundProbe, MagicSocket, ProbeStream};
use crate::punch::{PathKind, PunchOutcome, path_for_candidate};

/// How many addresses a peer may add to its own path set by answering from
/// somewhere it never announced. Same bound the punch uses, for the same
/// reason: anyone who reaches the port can send a probe frame.
const MAX_LEARNED_PATHS: usize = 16;

/// How many addresses a peer may add by publishing new ones.
///
/// The same bound for the same reason, one step further out: a peer behind a
/// carrier NAT republishes a fresh public port every few minutes for as long
/// as the session lasts, and each one arrives here. Every address in the set
/// is probed whenever the path in use falters, so an unbounded set turns a
/// long session into a slower and slower recovery.
const MAX_DISCOVERED_PATHS: usize = 16;

/// Stray pongs in a row after which an address is retired.
///
/// One misrouted answer can be a network mid-change; three in a row is a
/// pattern, and it is a pattern that never resolves on its own — a peer with
/// two addresses answers probes to the unpreferred one from the preferred one
/// for as long as both exist. Matches the heartbeat-miss tolerance: the path
/// would be declared dead after this many silent probes anyway, so retiring on
/// the same count gives up no patience the path was owed.
const MAX_STRAY_PONGS: u32 = 3;

/// How long a probe may wait for a socket that will not take it yet.
///
/// This loop answers the peer's heartbeats as well as sending its own, so a
/// send that parks in the socket stops this side answering anything — and it
/// parks precisely when the send buffer is full, which is the middle of a chunk
/// burst. The peer then counts misses against a path that is working perfectly,
/// and our own congestion becomes its outage. A socket that cannot take a
/// probe-sized datagram in this long is one worth dropping the probe for, which
/// is what the socket itself would do with it.
const SEND_PATIENCE: Duration = Duration::from_millis(100);

#[derive(Debug, Clone)]
pub struct PathConfig {
    /// How often the path in use is pinged.
    ///
    /// DESIGN §5.0 says twenty seconds with three misses tolerated. That is one
    /// minute to notice a dead path — longer than QUIC's own idle timeout, so
    /// the connection would be gone before this layer ever acted. Five seconds
    /// costs 77 bytes each and detects a failure well inside it.
    pub heartbeat: Duration,
    /// Unanswered probes in a row before a path is considered failed.
    pub heartbeat_misses: u32,
    /// How often paths that are not in use are probed.
    pub explore_interval: Duration,
    /// How long alternatives keep being probed after a path is established.
    /// A network that is going to offer something better offers it early.
    pub explore_for: Duration,
    /// How often an alternative is probed once that window has closed.
    ///
    /// They used to stop being probed at all, which made their liveness a
    /// record of the last time anyone looked — a path that died an hour ago
    /// still counted as somewhere to fail over to, and failing over to it cost
    /// the outage all over again. Slowly is enough to keep the answer roughly
    /// current, and it keeps the NAT mapping on a path worth falling back to
    /// from closing while it waits.
    pub standby_interval: Duration,
    /// Consecutive answers a better path needs before traffic moves to it.
    pub switch_confirmations: u32,
    /// How much faster a path of the *same* class has to be before traffic
    /// moves to it, as a fixed margin the relative test below is measured
    /// against.
    ///
    /// Class says which kind of path is likely to hold up, and that ranks
    /// first. Between two of a kind only the round trip separates them, and
    /// without a margin the smoothing noise on two similar paths would be
    /// enough to keep swapping between them.
    pub switch_margin: Duration,
    /// How long a probe may go unanswered before it counts as a miss.
    pub probe_timeout: Duration,
    /// How long to keep re-probing everything once no path is left, before
    /// giving up on the peer.
    pub recovery: Duration,
}

impl Default for PathConfig {
    fn default() -> Self {
        Self {
            heartbeat: Duration::from_secs(5),
            heartbeat_misses: 3,
            explore_interval: Duration::from_secs(5),
            explore_for: Duration::from_secs(30),
            standby_interval: Duration::from_secs(30),
            switch_confirmations: 3,
            switch_margin: Duration::from_millis(15),
            probe_timeout: Duration::from_secs(3),
            recovery: Duration::from_secs(10),
        }
    }
}

/// A path the session learned about after the punch was over.
///
/// Forwarded paths arrive this way: a third node reports that it is willing to
/// carry packets to this peer, which can happen long after direct probing gave
/// up.
#[derive(Debug, Clone, Copy)]
pub struct Discovered {
    pub addr: SocketAddr,
    pub kind: PathKind,
}

/// News the session hands a running path task.
#[derive(Debug, Clone, Copy)]
pub enum PathNews {
    /// A path learned after the punch was over.
    Found(Discovered),
    /// This machine's own addresses changed. Every route was measured on a
    /// network that no longer exists: the path in use may be dead without a
    /// single miss recorded against it, and an alternative that never answered
    /// may be one interface-flap away from being the best one. Waiting out
    /// the standby schedule to find out costs most of QUIC's idle timeout.
    NetworkChanged,
}

/// What the path layer tells the session about.
#[derive(Debug, Clone)]
pub enum PathUpdate {
    /// Traffic for this peer now leaves through a different path.
    Active {
        addr: SocketAddr,
        kind: PathKind,
        rtt: Duration,
        /// What it replaced, or `None` for the first path of the session.
        previous: Option<PathKind>,
        /// Whether the sender's congestion and RTT estimates now describe a
        /// path that is no longer in use.
        ///
        /// True for every switch — the connection did not migrate, so nothing
        /// reset it. It is recorded rather than acted on because the cost lands
        /// where it barely matters: the bulk direction is host to guest, and
        /// the host is the QUIC server, which does reset. The session samples
        /// the connection's own loss counters around a switch so this stays a
        /// measurement rather than an assumption.
        stale_state: bool,
    },
    /// Nothing reaches this peer any more. QUIC will ride out a short outage;
    /// this says the outage has started.
    Lost,
    /// Recovery ran out. The peer is unreachable and the session should let go.
    Unreachable,
}

#[derive(Debug)]
struct Path {
    addr: SocketAddr,
    kind: PathKind,
    /// Smoothed round trip, once anything has answered.
    rtt: Option<Duration>,
    misses: u32,
    /// Answers in a row, reset by any miss. This is the anti-flap counter.
    confirmations: u32,
    alive: bool,
    /// Adopted because something pinged us from here claiming to be the peer,
    /// rather than because the peer published it or a third node offered it.
    ///
    /// Probe frames carry no proof of who sent them, so this address is a hint
    /// and not a credential. It is worth keeping — a peer whose NAT rebinds
    /// starts arriving from somewhere new and nothing else will say so — but it
    /// is only ever a way back after the path in use has died, never a reason
    /// to leave one that is working. See `settle`.
    learned: bool,
    /// Pongs in a row that answered this path's probes from a different
    /// address, reset by any answer that matched.
    stray_pongs: u32,
    /// Given up on: everything sent to this address is answered from somewhere
    /// else, so it is another path's alias — a NAT mapping that stopped
    /// applying, or the unpreferred one of a peer's two addresses — not a route
    /// of its own. It can never prove itself, so probing it on the standby
    /// schedule would go on forever. A retired path is not probed at all; it
    /// comes back only if the peer announces the address afresh or this
    /// machine's own network changes, either of which may change how answers
    /// route.
    retired: bool,
    next_probe: Instant,
}

impl Path {
    fn new(addr: SocketAddr, kind: PathKind, next_probe: Instant) -> Self {
        Self {
            addr,
            kind,
            rtt: None,
            misses: 0,
            confirmations: 0,
            alive: false,
            learned: false,
            stray_pongs: 0,
            retired: false,
            next_probe,
        }
    }

    /// A path adopted from an unauthenticated ping.
    fn learned(addr: SocketAddr, kind: PathKind, next_probe: Instant) -> Self {
        Self {
            learned: true,
            ..Self::new(addr, kind, next_probe)
        }
    }

    /// Smooths in a fresh sample the way QUIC does, so one slow reply on a
    /// congested link cannot disqualify an otherwise good path.
    fn record_answer(&mut self, sample: Duration) {
        self.rtt = Some(match self.rtt {
            Some(current) => (current * 7 + sample) / 8,
            None => sample,
        });
        self.misses = 0;
        self.stray_pongs = 0;
        self.confirmations = self.confirmations.saturating_add(1);
        self.alive = true;
    }

    /// Gives a retired address another chance, because something about the
    /// world it was judged in has changed.
    fn revive(&mut self, now: Instant) {
        if self.retired {
            self.retired = false;
            self.stray_pongs = 0;
            self.next_probe = now;
        }
    }

    fn record_miss(&mut self, tolerated: u32) {
        self.misses = self.misses.saturating_add(1);
        self.confirmations = 0;
        if self.misses >= tolerated {
            self.alive = false;
        }
    }

    /// Ranks paths: class first, then round trip. Nothing that has never
    /// answered can win.
    fn rank(&self) -> Option<(u8, Duration)> {
        if !self.alive {
            return None;
        }
        Some((
            self.kind.priority(),
            self.rtt.unwrap_or(Duration::from_secs(1)),
        ))
    }
}

#[derive(Debug)]
struct Outstanding {
    path: usize,
    sent_at: Instant,
    expires_at: Instant,
}

/// The unchanging half of a probe: who is asking, of whom, through what.
struct Prober<'a> {
    socket: &'a Arc<MagicSocket>,
    local: NodeId,
    peer: NodeId,
    config: &'a PathConfig,
}

/// One peer's half of the path layer: who it is, how it reaches the network,
/// and where its news goes.
pub struct PathTask {
    pub socket: Arc<MagicSocket>,
    pub probes: ProbeStream,
    pub local: NodeId,
    pub peer: NodeId,
    /// The path the punch settled on, or the only one a forwarding node
    /// offered. Whatever it is, traffic starts there.
    pub established: PunchOutcome,
    pub config: PathConfig,
    pub updates: mpsc::Sender<(NodeId, PathUpdate)>,
    /// Paths found after the punch was over, and word of network changes.
    pub discovered: mpsc::Receiver<PathNews>,
}

/// Keeps one peer's paths healthy until it becomes unreachable or the session
/// drops its probe stream.
///
/// Updates carry the peer they belong to, so a host running one of these per
/// guest can feed them all into a single loop.
pub async fn maintain(task: PathTask) {
    let PathTask {
        socket,
        mut probes,
        local,
        peer,
        established,
        config,
        updates,
        mut discovered,
    } = task;
    let established = &established;
    let started = Instant::now();
    let mut paths = initial_paths(established, started, &config);
    let mut active = paths
        .iter()
        .position(|path| path.addr == established.peer_addr)
        .expect("the established path is always in the set");
    paths[active].alive = true;
    // Only when there is one. A path that settled on a probe which arrived
    // rather than one that came back has nothing to time, and seeding the
    // smoother with that zero would drag the first real sample down to an
    // eighth of itself.
    paths[active].rtt = (!established.rtt.is_zero()).then_some(established.rtt);
    paths[active].confirmations = config.switch_confirmations;
    socket.set_path(peer, established.peer_addr);

    let mut sent = HashMap::<u64, Outstanding>::new();
    // What the session has been told about the path in use. The first report
    // often carries no round trip, and without a second one a display has to
    // keep saying "measuring" for the rest of the session.
    let mut reported = paths[active].rtt;
    let mut explore_until = started + config.explore_for;
    let mut lost_since: Option<Instant> = None;
    let mut learned = 0;
    let mut adopted = 0;
    let prober = Prober {
        socket: &socket,
        local,
        peer,
        config: &config,
    };

    let sent_update = updates
        .send((
            peer,
            PathUpdate::Active {
                addr: established.peer_addr,
                kind: established.path,
                rtt: established.rtt,
                previous: None,
                stale_state: false,
            },
        ))
        .await;
    if sent_update.is_err() {
        return;
    }

    loop {
        let wake_at = next_wake(&paths, &sent, lost_since, &config);
        tokio::select! {
            _ = sleep_until(wake_at) => {
                let now = Instant::now();
                expire(&mut sent, &mut paths, now, &config);
                let exploring = now < explore_until || lost_since.is_some();
                probe_due(&prober, &mut paths, &mut sent, active, exploring, now).await;
                if let Some(update) =
                    settle(&socket, &mut paths, &mut active, &mut lost_since, peer, now, &config)
                {
                    // A path change reopens the search: the network just proved
                    // it is not what it was a moment ago.
                    let unreachable = matches!(update, PathUpdate::Unreachable);
                    if !unreachable {
                        explore_until = now + config.explore_for;
                    }
                    reported = paths[active].rtt;
                    if updates.send((peer, update)).await.is_err() || unreachable {
                        return;
                    }
                }

                // The path did not change, but what is known about it may
                // have. Saying so is what turns an unmeasured path into a
                // number on somebody's screen — and then only when the number
                // would read differently. The smoother works in nanoseconds, so
                // testing that it moved at all made this fire on every single
                // heartbeat, for every peer, for the whole session.
                if let Some(rtt) = paths[active].rtt
                    && worth_reporting(rtt, reported)
                {
                    reported = Some(rtt);
                    let update = PathUpdate::Active {
                        addr: paths[active].addr,
                        kind: paths[active].kind,
                        rtt,
                        previous: None,
                        stale_state: false,
                    };
                    if updates.send((peer, update)).await.is_err() {
                        return;
                    }
                }
            }
            inbound = probes.recv() => {
                let Some(inbound) = inbound else { return };
                receive(&prober, inbound, &mut paths, &mut sent, &mut learned).await;
            }
            Some(news) = discovered.recv() => match news {
                PathNews::Found(found) => {
                    let now = Instant::now();
                    if adopt(peer, &mut paths, active, &mut adopted, &found, now) {
                        // Something changed about the network, so look again at
                        // everything rather than only at the newcomer.
                        explore_until = now + config.explore_for;
                    }
                }
                PathNews::NetworkChanged => {
                    tracing::info!(%peer, "this machine's network changed; re-proving every path");
                    let now = Instant::now();
                    explore_until = now + config.explore_for;
                    for path in &mut paths {
                        // Answers route differently on a different network, so
                        // a retired alias gets its chance back too.
                        path.revive(now);
                        path.next_probe = now;
                    }
                }
            }
        }
    }
}

/// Folds a discovered candidate into the path set. Says whether anything
/// changed that is worth reopening the exploration window over.
///
/// An address that is already known is not simply dropped: the announcement
/// may know something the path set only guessed. A learned path's kind came
/// from the shape of its address alone, and the wrong guess is sticky — the
/// dedup here used to discard the very candidate carrying the correction, so a
/// same-subnet address once mislabelled could never outrank the path in use,
/// however many times the peer said otherwise. The peer vouching for an
/// address also ends its probation (see `settle` on learned paths), and gives
/// a retired alias another chance.
fn adopt(
    peer: NodeId,
    paths: &mut Vec<Path>,
    active: usize,
    adopted: &mut usize,
    found: &Discovered,
    now: Instant,
) -> bool {
    if let Some(path) = paths.iter_mut().find(|path| path.addr == found.addr) {
        let corrected = found.kind.priority() > path.kind.priority();
        if corrected {
            tracing::info!(
                %peer,
                addr = %path.addr,
                was = ?path.kind,
                kind = ?found.kind,
                "the peer's announcement corrected a guessed path kind",
            );
            path.kind = found.kind;
        }
        let revived = path.retired;
        path.revive(now);
        path.learned = false;
        // A punch may just have opened what was closed when this address was
        // last tried, and a mapping nobody uses does not stay open for long.
        let silent = !path.alive && path.rtt.is_none();
        if silent {
            path.next_probe = now;
        }
        return corrected || revived || silent;
    }
    if *adopted >= MAX_DISCOVERED_PATHS {
        // A peer behind a symmetric NAT fills the set with ports that never
        // answered. The newest address is a better bet than any of those, and
        // it may be one that a punch has just proven.
        let Some(silent) = paths
            .iter()
            .enumerate()
            .position(|(index, path)| index != active && !path.alive && path.rtt.is_none())
        else {
            return false;
        };
        tracing::info!(%peer, addr = %found.addr, kind = ?found.kind, "a new path to try");
        paths[silent] = Path::new(found.addr, found.kind, now);
        return true;
    }
    tracing::info!(%peer, addr = %found.addr, kind = ?found.kind, "a new path to try");
    paths.push(Path::new(found.addr, found.kind, now));
    *adopted += 1;
    true
}

/// What kind of path a source address the peer never announced looks like.
///
/// The shape of the address is all there is to go on. A private or link-local
/// IPv4 source is a machine on this network — calling it Punched, as this once
/// did, priced a same-subnet route below a direct IPv6 one, and a guest whose
/// host walked over to the same Wi-Fi sat on the slower label forever. Any
/// other IPv4 source arrived through somebody's NAT, which is what Punched
/// means. The socket is dual-stack, so a v4 source can arrive in v6-mapped
/// clothes; `to_canonical` undresses it.
fn learned_kind(source: SocketAddr) -> PathKind {
    match source.ip().to_canonical() {
        std::net::IpAddr::V6(_) => PathKind::DirectIpv6,
        std::net::IpAddr::V4(ip) if ip.is_private() || ip.is_link_local() => PathKind::Lan,
        std::net::IpAddr::V4(_) => PathKind::Punched,
    }
}

/// Every address worth keeping an eye on, with the one that won the punch
/// marked so it is not re-probed immediately.
fn initial_paths(established: &PunchOutcome, now: Instant, config: &PathConfig) -> Vec<Path> {
    let mut paths = Vec::new();
    for candidate in &established.candidates {
        if paths.iter().any(|path: &Path| path.addr == candidate.addr) {
            continue;
        }
        paths.push(Path::new(
            candidate.addr,
            path_for_candidate(candidate),
            now + config.explore_interval,
        ));
    }
    if !paths.iter().any(|path| path.addr == established.peer_addr) {
        paths.push(Path::new(
            established.peer_addr,
            established.path,
            now + config.heartbeat,
        ));
    }
    paths
}

fn next_wake(
    paths: &[Path],
    sent: &HashMap<u64, Outstanding>,
    lost_since: Option<Instant>,
    config: &PathConfig,
) -> Instant {
    let mut wake = Instant::now() + config.heartbeat;
    for path in paths {
        wake = wake.min(path.next_probe);
    }
    for outstanding in sent.values() {
        wake = wake.min(outstanding.expires_at);
    }
    if let Some(since) = lost_since {
        wake = wake.min(since + config.recovery);
    }
    wake
}

/// Counts probes that were never answered against their path.
fn expire(
    sent: &mut HashMap<u64, Outstanding>,
    paths: &mut [Path],
    now: Instant,
    config: &PathConfig,
) {
    sent.retain(|_, outstanding| {
        if outstanding.expires_at > now {
            return true;
        }
        paths[outstanding.path].record_miss(config.heartbeat_misses);
        false
    });
}

/// Sends the probes that have come due.
async fn probe_due(
    prober: &Prober<'_>,
    paths: &mut [Path],
    sent: &mut HashMap<u64, Outstanding>,
    active: usize,
    exploring: bool,
    now: Instant,
) {
    let mut due = Vec::new();
    for (index, path) in paths.iter_mut().enumerate() {
        if path.next_probe > now {
            continue;
        }
        // The schedule moves whether or not the probe is sent. A path that is
        // skipped but keeps a due time in the past leaves `next_wake` pinned
        // there, and the loop stops sleeping for the rest of the session.
        path.next_probe = now
            + match (index == active, exploring) {
                (true, _) => prober.config.heartbeat,
                (false, true) => prober.config.explore_interval,
                // Once exploration is over the alternatives are watched slowly
                // rather than not at all, so that what is known about them
                // stays worth acting on when the path in use fails.
                (false, false) => prober.config.standby_interval,
            };
        // The schedule moves, the probe is withheld: a retired address would
        // answer from somewhere else again, and asking forever is what
        // retirement ended.
        if path.retired {
            continue;
        }
        due.push(index);
    }
    for index in due {
        send(prober, paths, sent, index, now).await;
    }
}

async fn send(
    prober: &Prober<'_>,
    paths: &mut [Path],
    sent: &mut HashMap<u64, Outstanding>,
    index: usize,
    now: Instant,
) {
    let transaction_id = rand::random::<u64>();
    let frame = ProbeFrame::ping(prober.local, prober.peer, transaction_id);
    let key = prober.socket.probe_key(prober.peer);
    let delivered = timeout(
        SEND_PATIENCE,
        prober
            .socket
            .send_to(paths[index].addr, &frame.encode(key.as_ref())),
    )
    .await;
    match delivered {
        // Nothing was booked and nothing is held against the path: a socket too
        // busy to take a probe has said something about this machine, not about
        // the route. The next heartbeat comes round soon enough.
        Err(_) => tracing::debug!(
            peer = %prober.peer,
            address = %paths[index].addr,
            "gave up waiting for the socket to take a probe",
        ),
        Ok(Ok(())) => {
            sent.insert(
                transaction_id,
                Outstanding {
                    path: index,
                    sent_at: now,
                    expires_at: now + prober.config.probe_timeout,
                },
            );
        }
        // A refused send is a definite answer rather than a lost packet: the
        // route to this address is gone, which is exactly the network change
        // this layer exists to notice. Nothing was booked, so waiting for a
        // probe to time out would wait for one that will never expire, and the
        // path would stay `alive` with no probe outstanding forever.
        Ok(Err(error)) => {
            let peer = prober.peer;
            let address = paths[index].addr;
            tracing::debug!(%peer, %address, "a probe could not be sent: {error}");
            paths[index].record_miss(prober.config.heartbeat_misses);
        }
    }
}

/// Answers the peer's own probes and books our answers.
async fn receive(
    prober: &Prober<'_>,
    inbound: InboundProbe,
    paths: &mut Vec<Path>,
    sent: &mut HashMap<u64, Outstanding>,
    learned: &mut usize,
) {
    let InboundProbe {
        source,
        frame,
        authenticated,
    } = inbound;
    if frame.source != prober.peer || frame.destination != prober.local {
        return;
    }
    // The peer picks its own outbound path, and its QUIC datagrams arrive
    // from the same addresses its probes do. Telling the socket about every
    // proven source is what lets traffic in over a path this side never chose
    // — without it, two ends that settle on different paths each discard the
    // other's datagrams while every probe succeeds.
    if authenticated {
        prober.socket.observe_path(prober.peer, source);
    }
    let key = prober.socket.probe_key(prober.peer);
    match frame.kind {
        // Answering matters as much as asking: the peer is running this same
        // loop, and an unanswered heartbeat is how it decides a path is dead.
        FrameKind::Ping => {
            // Bounded for the same reason as the probe above, and more sharply
            // felt: this is the answer the peer is waiting for, so blocking here
            // to send it is how a missed answer turns into a missed answer.
            let _ = timeout(
                SEND_PATIENCE,
                prober
                    .socket
                    .send_to(source, &frame.pong(prober.local).encode(key.as_ref())),
            )
            .await;
            if !paths.iter().any(|path| path.addr == source) && *learned < MAX_LEARNED_PATHS {
                let kind = learned_kind(source);
                let peer = prober.peer;
                tracing::debug!(%peer, %source, ?kind, "learned a path the peer never announced");
                // A tag the peer's key produced is proof this address really
                // is the peer, so it is a candidate like any other. Without one
                // it is a claim anybody could make, and only good enough to
                // fall back to. See `settle`.
                paths.push(if authenticated {
                    Path::new(source, kind, Instant::now())
                } else {
                    Path::learned(source, kind, Instant::now())
                });
                *learned += 1;
            }
        }
        FrameKind::Pong => {
            let Some(outstanding) = sent.get(&frame.transaction_id) else {
                return;
            };
            // The transaction id says which probe this answers. It does not say
            // the answer came back the way the probe went out, and anyone who
            // saw the ping knows it — a carrier forwarding probes for a route
            // it is an end of, or an address that was learned rather than
            // proven. Crediting a path for an answer that arrived from
            // somewhere else is how a path that stopped carrying anything goes
            // on looking healthy. Leaving it outstanding lets it expire as the
            // miss it is.
            let index = outstanding.path;
            if paths[index].addr != source {
                let path = &mut paths[index];
                path.stray_pongs = path.stray_pongs.saturating_add(1);
                if path.stray_pongs >= MAX_STRAY_PONGS && !path.retired {
                    path.retired = true;
                    path.alive = false;
                    tracing::info!(
                        peer = %prober.peer,
                        addr = %path.addr,
                        answers_from = %source,
                        "every answer comes from another address; retiring this one",
                    );
                } else {
                    tracing::debug!(
                        %source,
                        probed = %path.addr,
                        "dropped a pong that came back from somewhere else",
                    );
                }
                return;
            }
            let sample = outstanding.sent_at.elapsed();
            sent.remove(&frame.transaction_id);
            paths[index].record_answer(sample);
        }
    }
}

/// The smallest change in round trip a display would show differently.
///
/// Anything finer is the smoother settling rather than the network moving, and
/// reporting it is one event per heartbeat per peer that says nothing.
const REPORTABLE_RTT_STEP: Duration = Duration::from_millis(1);

/// Whether a fresh round trip is worth telling the session about.
fn worth_reporting(rtt: Duration, reported: Option<Duration>) -> bool {
    match reported {
        // The first measurement always is: without it a display has nothing to
        // show but "measuring" for the rest of the session.
        None => true,
        Some(reported) => rtt.abs_diff(reported) >= REPORTABLE_RTT_STEP,
    }
}

/// Whether one path beats another by enough to be worth moving a game onto.
///
/// Both a fixed margin and a proportion have to be cleared, because either
/// alone misjudges one end of the range this runs across: on a local network
/// everything is within a millisecond or two of everything else, where a
/// proportion alone would keep swapping on smoothing noise, and on a slow link
/// the same fixed margin is a rounding error.
fn meaningfully_faster(candidate: &Path, current: &Path, config: &PathConfig) -> bool {
    let (Some(candidate), Some(current)) = (candidate.rtt, current.rtt) else {
        return false;
    };
    candidate + config.switch_margin <= current && candidate * 4 <= current * 3
}

/// Decides which path traffic should be on, and reports a change.
fn settle(
    socket: &Arc<MagicSocket>,
    paths: &mut [Path],
    active: &mut usize,
    lost_since: &mut Option<Instant>,
    peer: NodeId,
    now: Instant,
    config: &PathConfig,
) -> Option<PathUpdate> {
    let best = paths
        .iter()
        .enumerate()
        .filter_map(|(index, path)| path.rank().map(|rank| (index, rank)))
        .min_by_key(|(_, (priority, rtt))| (std::cmp::Reverse(*priority), *rtt))
        .map(|(index, _)| index);

    let Some(best) = best else {
        socket.clear_path(peer);
        let since = *lost_since.get_or_insert(now);
        if now >= since + config.recovery {
            tracing::warn!(%peer, "no path answered during recovery; giving up on the peer");
            return Some(PathUpdate::Unreachable);
        }
        // Report the outage once, not on every tick.
        return (since == now).then_some(PathUpdate::Lost);
    };

    let recovered = lost_since.take().is_some();
    if best == *active && paths[*active].alive && !recovered {
        return None;
    }

    let failed = !paths[*active].alive;
    // A learned address is never a reason to leave a path that is working. Its
    // class comes from the shape of the address alone, so an unauthenticated
    // ping from anywhere reachable would otherwise be enough to outrank the
    // path in use and, after a few answers the sender is free to give, take a
    // live session onto an address nobody proved belonged to the peer. It can
    // still be fallen back to below, which is the job it is kept for.
    let better = match paths[best]
        .kind
        .priority()
        .cmp(&paths[*active].kind.priority())
    {
        std::cmp::Ordering::Greater => true,
        // Two paths of a kind are separated by nothing but the round trip, and
        // a class that ranks first cannot express "the same, but forty
        // milliseconds closer". Without this a session that punched to a slow
        // address stayed on it for as long as it kept answering, however much
        // better the address beside it turned out to be.
        std::cmp::Ordering::Equal => meaningfully_faster(&paths[best], &paths[*active], config),
        std::cmp::Ordering::Less => false,
    };
    let proven =
        !paths[best].learned && better && paths[best].confirmations >= config.switch_confirmations;
    // A better path has to earn the switch; a broken one gives it away.
    if !(failed || recovered || proven) {
        return None;
    }

    // Recovering onto the path that was already in use is not a change of
    // path, and reporting one makes the launcher say "ip4 to ip4" and costs a
    // switch measurement — which is meant to be how the price of a real switch
    // is known, not a number polluted by switches that never happened.
    let previous = (best != *active).then(|| paths[*active].kind);
    *active = best;
    let path = &paths[best];
    tracing::info!(
        %peer,
        addr = %path.addr,
        kind = ?path.kind,
        rtt_ms = path.rtt.unwrap_or_default().as_millis(),
        ?previous,
        reason = if failed { "the path in use stopped answering" } else { "a better path proved itself" },
        "switching paths",
    );
    socket.set_path(peer, path.addr);
    Some(PathUpdate::Active {
        addr: path.addr,
        kind: path.kind,
        rtt: path.rtt.unwrap_or_default(),
        previous,
        stale_state: previous.is_some(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn path(kind: PathKind, port: u16, alive: bool, rtt_ms: u64) -> Path {
        Path {
            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            kind,
            rtt: Some(Duration::from_millis(rtt_ms)),
            misses: 0,
            confirmations: 0,
            alive,
            learned: false,
            stray_pongs: 0,
            retired: false,
            next_probe: Instant::now(),
        }
    }

    async fn socket() -> Arc<MagicSocket> {
        MagicSocket::new(crate::network::SocketSet::bind(0).await.unwrap()).unwrap()
    }

    /// The peer's datagrams arrive from whatever path *it* chose, which this
    /// side may never have sent to. A proven probe source has to reach the
    /// socket's inbound table, and an unproven one must not: probe frames are
    /// forgeable until they carry a tag.
    #[tokio::test]
    async fn a_proven_source_is_handed_to_the_socket_and_a_claimed_one_is_not() {
        let socket = socket().await;
        let (local, peer) = (peer_id(), peer_id());
        socket.attach_peer(peer);
        let config = PathConfig::default();
        let prober = Prober {
            socket: &socket,
            local,
            peer,
            config: &config,
        };
        let mut paths = Vec::new();
        let mut sent = HashMap::new();
        let mut learned = 0;

        let proven = SocketAddr::from((Ipv4Addr::LOCALHOST, 4_100));
        let inbound = InboundProbe {
            source: proven,
            frame: ProbeFrame::ping(peer, local, 9),
            authenticated: true,
        };
        receive(&prober, inbound, &mut paths, &mut sent, &mut learned).await;
        assert!(socket.recognizes(proven));

        let claimed = SocketAddr::from((Ipv4Addr::LOCALHOST, 4_101));
        let inbound = InboundProbe {
            source: claimed,
            frame: ProbeFrame::ping(peer, local, 10),
            authenticated: false,
        };
        receive(&prober, inbound, &mut paths, &mut sent, &mut learned).await;
        assert!(!socket.recognizes(claimed));
    }

    /// The shape of the address is the only witness for a source the peer
    /// never announced, and a private IPv4 neighbour must not be priced as a
    /// hole-punched route: a host that walks onto the guest's own Wi-Fi
    /// arrives from exactly such an address, and the mislabel kept the
    /// same-subnet route from ever outranking a direct IPv6 one.
    #[test]
    fn a_learned_source_is_classified_by_its_address() {
        assert_eq!(
            learned_kind("192.168.1.9:1".parse().unwrap()),
            PathKind::Lan
        );
        assert_eq!(
            learned_kind("[::ffff:10.0.0.2]:1".parse().unwrap()),
            PathKind::Lan
        );
        assert_eq!(
            learned_kind("169.254.7.7:1".parse().unwrap()),
            PathKind::Lan
        );
        assert_eq!(
            learned_kind("203.0.113.9:1".parse().unwrap()),
            PathKind::Punched
        );
        assert_eq!(
            learned_kind("[2001:db8::1]:1".parse().unwrap()),
            PathKind::DirectIpv6
        );
    }

    /// A learned path's kind is a guess, and the guess used to be sticky: the
    /// announcement that knew better was thrown away as a duplicate, so the
    /// wrong label could outlive any number of corrections. An announcement
    /// upgrades the record; it never downgrades it, and repeating it is not
    /// news.
    #[test]
    fn the_peers_announcement_corrects_a_guessed_kind() {
        let peer = peer_id();
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 4_300));
        let now = Instant::now();
        let mut paths = vec![Path::learned(addr, PathKind::Punched, now)];
        let mut adopted = 0;

        let news = Discovered {
            addr,
            kind: PathKind::Lan,
        };
        assert!(adopt(peer, &mut paths, 0, &mut adopted, &news, now));
        assert_eq!(paths[0].kind, PathKind::Lan);
        assert!(
            !paths[0].learned,
            "announced now, so no longer on probation"
        );
        assert_eq!(adopted, 0, "a correction is not a new path");

        paths[0].record_answer(Duration::from_millis(5));
        assert!(!adopt(peer, &mut paths, 0, &mut adopted, &news, now));
        let worse = Discovered {
            addr,
            kind: PathKind::Punched,
        };
        assert!(!adopt(peer, &mut paths, 0, &mut adopted, &worse, now));
        assert_eq!(paths[0].kind, PathKind::Lan);
    }

    /// A NAT mapping that stopped applying, or the unpreferred of a peer's two
    /// addresses, answers every probe from somewhere else. Each answer is
    /// rightly dropped — but the address used to be probed on the standby
    /// schedule forever. Three strays in a row retire it, and the peer
    /// announcing the address afresh gives it another chance.
    #[tokio::test]
    async fn an_address_that_answers_from_somewhere_else_is_retired() {
        let socket = socket().await;
        let (local, peer) = (peer_id(), peer_id());
        socket.attach_peer(peer);
        let config = PathConfig::default();
        let prober = Prober {
            socket: &socket,
            local,
            peer,
            config: &config,
        };

        let probed = SocketAddr::from((Ipv4Addr::LOCALHOST, 4_200));
        let elsewhere = SocketAddr::from((Ipv4Addr::LOCALHOST, 4_201));
        let mut paths = vec![Path::new(probed, PathKind::DirectIpv6, Instant::now())];
        let mut sent = HashMap::new();
        let mut learned = 0;

        for id in 0..u64::from(MAX_STRAY_PONGS) {
            assert!(!paths[0].retired);
            sent.insert(
                id,
                Outstanding {
                    path: 0,
                    sent_at: Instant::now(),
                    expires_at: Instant::now() + Duration::from_secs(3),
                },
            );
            let pong = ProbeFrame::ping(local, peer, id).pong(peer);
            let inbound = InboundProbe {
                source: elsewhere,
                frame: pong,
                authenticated: true,
            };
            receive(&prober, inbound, &mut paths, &mut sent, &mut learned).await;
        }
        assert!(paths[0].retired);
        assert!(!paths[0].alive);

        let mut adopted = 0;
        let announced = Discovered {
            addr: probed,
            kind: PathKind::DirectIpv6,
        };
        assert!(adopt(
            peer,
            &mut paths,
            0,
            &mut adopted,
            &announced,
            Instant::now()
        ));
        assert!(!paths[0].retired);
        assert_eq!(paths[0].stray_pongs, 0);
    }

    /// Hours with a peer that republishes a dead port every few minutes must
    /// not leave the one address that works without a place.
    #[tokio::test]
    async fn a_full_set_gives_up_an_address_that_never_answered() {
        let peer = peer_id();
        let now = Instant::now();
        let mut paths = vec![path(PathKind::Via, 1, true, 40)];
        let mut adopted = 0;
        let found = |port| Discovered {
            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            kind: PathKind::Punched,
        };
        for port in 100..100 + MAX_DISCOVERED_PATHS as u16 {
            assert!(adopt(peer, &mut paths, 0, &mut adopted, &found(port), now));
        }
        let full = paths.len();
        assert!(adopt(peer, &mut paths, 0, &mut adopted, &found(900), now));
        assert_eq!(paths.len(), full);
        assert!(paths.iter().any(|path| path.addr.port() == 900));
        assert_eq!(paths[0].kind, PathKind::Via, "the path in use stays");

        for path in &mut paths {
            path.record_answer(Duration::from_millis(5));
        }
        assert!(!adopt(peer, &mut paths, 0, &mut adopted, &found(901), now));
    }

    /// A punch often opens an address that was announced long before and never
    /// answered. Left to the slow schedule, its mapping would close again.
    #[tokio::test]
    async fn an_address_that_never_answered_is_tried_at_once_when_heard_of_again() {
        let peer = peer_id();
        let now = Instant::now();
        let mut paths = vec![
            path(PathKind::Via, 1, true, 40),
            path(PathKind::Punched, 2, false, 40),
        ];
        paths[1].rtt = None;
        let mut adopted = 0;
        let found = Discovered {
            addr: paths[1].addr,
            kind: PathKind::Punched,
        };
        paths[1].next_probe = now + Duration::from_secs(30);
        assert!(adopt(peer, &mut paths, 0, &mut adopted, &found, now));
        assert_eq!(paths[1].next_probe, now);

        paths[1].record_answer(Duration::from_millis(40));
        assert!(!adopt(peer, &mut paths, 0, &mut adopted, &found, now));
    }

    fn peer_id() -> NodeId {
        crate::identity::Identity::generate().unwrap().node_id()
    }

    /// The acceptance test for the whole design: moving a peer's traffic to a
    /// different path must not cost the QUIC connection, the stream on it, or
    /// the bytes in flight. If a switch broke any of those, a player would be
    /// thrown out of the world every time their network changed.
    #[tokio::test]
    async fn a_live_stream_survives_a_path_switch() {
        use crate::identity::Identity;
        use crate::network::SocketSet;

        let host_identity = Identity::generate().unwrap();
        let guest_identity = Identity::generate().unwrap();
        let host_socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let guest_socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let host = crate::transport::host_endpoint(host_socket.clone(), &host_identity).unwrap();
        let guest =
            crate::transport::client_endpoint(guest_socket.clone(), &guest_identity).unwrap();
        let host_port = host.local_addr().unwrap().port();
        let guest_port = guest.local_addr().unwrap().port();

        // Two genuinely different routes to the same host socket: the loopback
        // interface answers on every 127.0.0.0/8 address.
        let first = SocketAddr::from(([127, 0, 0, 1], host_port));
        let second = SocketAddr::from(([127, 0, 0, 2], host_port));

        // In a session the host learns these from the guest's probe frames.
        host_socket.attach_peer(guest_identity.node_id());
        for source in [
            SocketAddr::from(([127, 0, 0, 2], guest_port)),
            SocketAddr::from(([127, 0, 0, 1], guest_port)),
        ] {
            host_socket.set_path(guest_identity.node_id(), source);
        }

        let echo = tokio::spawn(async move {
            let connection = crate::transport::accept_one(&host).await.unwrap();
            let (mut send, mut receive) = connection.accept_bi().await.unwrap();
            let mut buffer = [0_u8; 64];
            while let Ok(Some(read)) = receive.read(&mut buffer).await {
                send.write_all(&buffer[..read]).await.unwrap();
            }
            connection
        });

        let host_addr = guest_socket.attach_peer(host_identity.node_id());
        guest_socket.set_path(host_identity.node_id(), first);
        let connection = crate::transport::connect_one(&guest, host_addr)
            .await
            .unwrap();
        let (mut send, mut receive) = connection.open_bi().await.unwrap();

        let round_trip = async |send: &mut quinn::SendStream,
                                receive: &mut quinn::RecvStream,
                                message: &[u8]| {
            send.write_all(message).await.unwrap();
            let mut echoed = vec![0_u8; message.len()];
            tokio::time::timeout(Duration::from_secs(5), receive.read_exact(&mut echoed))
                .await
                .expect("the echo comes back")
                .unwrap();
            assert_eq!(echoed, message);
        };

        round_trip(&mut send, &mut receive, b"before the switch").await;
        let addr_before = connection.remote_address();

        // The switch itself. Nothing above this line is told about it.
        guest_socket.set_path(host_identity.node_id(), second);
        assert_eq!(
            guest_socket.active_path(host_identity.node_id()),
            Some(second)
        );

        round_trip(&mut send, &mut receive, b"after the switch").await;
        assert_eq!(
            connection.remote_address(),
            addr_before,
            "the peer's address is what QUIC would migrate on; it must not move",
        );
        assert_eq!(
            connection.stats().path.black_holes_detected,
            0,
            "the new path carried traffic without stalling",
        );

        send.finish().unwrap();
        drop(receive);
        let accepted = tokio::time::timeout(Duration::from_secs(5), echo)
            .await
            .expect("the host side finishes")
            .unwrap();
        accepted.close(quinn::VarInt::from_u32(0), b"test complete");
    }

    /// One lucky reply on a better path must not move a working game onto it.
    #[tokio::test]
    async fn a_better_path_has_to_prove_itself_before_traffic_moves() {
        let config = PathConfig::default();
        let socket = socket().await;
        let peer = peer_id();
        socket.attach_peer(peer);
        let mut paths = vec![
            path(PathKind::Punched, 1, true, 40),
            path(PathKind::Lan, 2, true, 5),
        ];
        let mut active = 0;
        let mut lost = None;

        for answers in 1..config.switch_confirmations {
            paths[1].confirmations = answers;
            assert!(
                settle(
                    &socket,
                    &mut paths,
                    &mut active,
                    &mut lost,
                    peer,
                    Instant::now(),
                    &config
                )
                .is_none(),
                "{answers} answers is not yet proof",
            );
            assert_eq!(active, 0);
        }

        paths[1].confirmations = config.switch_confirmations;
        let update = settle(
            &socket,
            &mut paths,
            &mut active,
            &mut lost,
            peer,
            Instant::now(),
            &config,
        )
        .expect("a proven better path takes over");
        assert_eq!(active, 1);
        assert!(matches!(
            update,
            PathUpdate::Active {
                kind: PathKind::Lan,
                previous: Some(PathKind::Punched),
                stale_state: true,
                ..
            }
        ));
        assert_eq!(socket.active_path(peer), Some(paths[1].addr));
    }

    /// The opposite rule: a dead path is replaced at once, because the wait
    /// would be spent disconnected.
    #[tokio::test]
    async fn a_failed_path_is_replaced_without_waiting_for_confirmations() {
        let config = PathConfig::default();
        let socket = socket().await;
        let peer = peer_id();
        socket.attach_peer(peer);
        // The survivor is a *worse* class and has never been confirmed, so
        // only the failure can explain a switch.
        let mut paths = vec![
            path(PathKind::Lan, 1, false, 5),
            path(PathKind::Punched, 2, true, 90),
        ];
        let mut active = 0;
        let mut lost = None;

        let update = settle(
            &socket,
            &mut paths,
            &mut active,
            &mut lost,
            peer,
            Instant::now(),
            &config,
        )
        .expect("the failure is reported");
        assert_eq!(active, 1);
        assert!(matches!(
            update,
            PathUpdate::Active {
                kind: PathKind::Punched,
                ..
            }
        ));
    }

    /// Losing every path is an outage, not a disconnection: QUIC rides out far
    /// more than this, so the session is only told to give up once recovery
    /// has genuinely run out.
    #[tokio::test]
    async fn losing_every_path_reports_an_outage_before_it_reports_defeat() {
        let config = PathConfig::default();
        let socket = socket().await;
        let peer = peer_id();
        socket.attach_peer(peer);
        socket.set_path(peer, SocketAddr::from((Ipv4Addr::LOCALHOST, 1)));
        let mut paths = vec![path(PathKind::Lan, 1, false, 5)];
        let mut active = 0;
        let mut lost = None;
        let started = Instant::now();

        assert!(matches!(
            settle(
                &socket,
                &mut paths,
                &mut active,
                &mut lost,
                peer,
                started,
                &config
            ),
            Some(PathUpdate::Lost),
        ));
        assert_eq!(socket.active_path(peer), None, "nothing is sent anywhere");
        assert!(
            settle(
                &socket,
                &mut paths,
                &mut active,
                &mut lost,
                peer,
                started + config.recovery / 2,
                &config
            )
            .is_none(),
            "the outage is reported once, not on every tick",
        );
        assert!(matches!(
            settle(
                &socket,
                &mut paths,
                &mut active,
                &mut lost,
                peer,
                started + config.recovery,
                &config
            ),
            Some(PathUpdate::Unreachable),
        ));
    }

    /// A path that comes back has to be put into service again, even though
    /// nothing about the ranking changed while it was gone.
    #[tokio::test]
    async fn a_path_that_recovers_is_put_back_into_service() {
        let config = PathConfig::default();
        let socket = socket().await;
        let peer = peer_id();
        socket.attach_peer(peer);
        let mut paths = vec![path(PathKind::Lan, 1, false, 5)];
        let mut active = 0;
        let mut lost = None;
        settle(
            &socket,
            &mut paths,
            &mut active,
            &mut lost,
            peer,
            Instant::now(),
            &config,
        );
        assert_eq!(socket.active_path(peer), None);

        paths[0].alive = true;
        assert!(matches!(
            settle(
                &socket,
                &mut paths,
                &mut active,
                &mut lost,
                peer,
                Instant::now(),
                &config
            ),
            Some(PathUpdate::Active { .. }),
        ));
        assert_eq!(socket.active_path(peer), Some(paths[0].addr));
    }

    #[test]
    fn a_path_fails_only_after_the_tolerated_number_of_misses() {
        let config = PathConfig::default();
        let mut path = path(PathKind::Lan, 1, true, 5);
        for _ in 1..config.heartbeat_misses {
            path.record_miss(config.heartbeat_misses);
            assert!(path.alive, "a single lost probe is not a failure");
        }
        path.record_miss(config.heartbeat_misses);
        assert!(!path.alive);
        path.record_answer(Duration::from_millis(7));
        assert!(path.alive && path.misses == 0);
    }

    /// `sleep_until` on a deadline that has passed returns immediately, so a
    /// path left due in the past pins the loop's next wake-up there and the
    /// task spins on a full core for the rest of the session. Skipping a path
    /// must therefore still move its schedule.
    #[tokio::test]
    async fn the_loop_still_sleeps_once_exploration_is_over() {
        let socket = socket().await;
        let config = PathConfig::default();
        let prober = Prober {
            socket: &socket,
            local: peer_id(),
            peer: peer_id(),
            config: &config,
        };
        let mut paths = vec![
            path(PathKind::Punched, 1, true, 5),
            path(PathKind::Lan, 2, true, 5),
        ];
        let mut sent = HashMap::new();

        // Both are due, and exploration has closed, so the standby is skipped.
        let now = Instant::now();
        probe_due(&prober, &mut paths, &mut sent, 0, false, now).await;

        assert!(
            next_wake(&paths, &sent, None, &config) > now,
            "a skipped path must not hold the wake-up in the past",
        );
    }

    /// A probe that cannot leave the machine is a definite answer rather than a
    /// lost packet. Nothing is booked in `sent`, so unless it counts as a miss
    /// here no timeout will ever fire for it and the path stays alive forever —
    /// with the layer that exists to notice network changes reporting nothing.
    #[tokio::test]
    async fn a_probe_that_cannot_be_sent_counts_against_the_path() {
        // Nothing in an IPv4-only set can reach an IPv6 address, so the send is
        // refused locally instead of being lost on the wire.
        let socket = MagicSocket::new(
            crate::network::SocketSet::bind_ipv4_only(0)
                .await
                .expect("bind an IPv4-only socket set"),
        )
        .unwrap();
        let config = PathConfig::default();
        let prober = Prober {
            socket: &socket,
            local: peer_id(),
            peer: peer_id(),
            config: &config,
        };
        let mut paths = vec![Path {
            addr: SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 41641)),
            kind: PathKind::DirectIpv6,
            rtt: Some(Duration::from_millis(5)),
            misses: 0,
            confirmations: config.switch_confirmations,
            alive: true,
            learned: false,
            stray_pongs: 0,
            retired: false,
            next_probe: Instant::now(),
        }];
        let mut sent = HashMap::new();

        for _ in 0..config.heartbeat_misses {
            send(&prober, &mut paths, &mut sent, 0, Instant::now()).await;
        }

        assert!(
            sent.is_empty(),
            "a refused send books nothing, so nothing can ever expire",
        );
        assert!(!paths[0].alive, "a path that cannot be sent on has failed");
    }

    /// An alternative that stopped being probed is not an alternative, it is a
    /// record of the last time anyone looked. Failing over to one that died
    /// half an hour ago costs the outage a second time.
    #[tokio::test]
    async fn alternatives_are_still_watched_after_exploration_closes() {
        let socket = socket().await;
        let config = PathConfig::default();
        let prober = Prober {
            socket: &socket,
            local: peer_id(),
            peer: peer_id(),
            config: &config,
        };
        let mut paths = vec![
            path(PathKind::Punched, 1, true, 5),
            path(PathKind::Lan, 2, true, 5),
        ];
        let mut sent = HashMap::new();

        let now = Instant::now();
        probe_due(&prober, &mut paths, &mut sent, 0, false, now).await;

        assert_eq!(sent.len(), 2, "the standby was not probed at all");
        assert_eq!(
            paths[1].next_probe,
            now + config.standby_interval,
            "and slowly, so watching it costs almost nothing",
        );
    }

    /// Class ranks first because it says which kind of path holds up, but it
    /// cannot express "the same, only much closer". Two paths of a kind are
    /// separated by nothing else, so the round trip has to be able to win —
    /// with enough of a margin that two similar paths do not swap forever.
    #[tokio::test]
    async fn a_much_faster_path_of_the_same_class_takes_over() {
        let socket = socket().await;
        let peer = peer_id();
        let config = PathConfig::default();

        let settle_between = |active_ms: u64, candidate_ms: u64| {
            let mut paths = vec![
                path(PathKind::Punched, 1, true, active_ms),
                path(PathKind::Punched, 2, true, candidate_ms),
            ];
            paths[1].confirmations = config.switch_confirmations;
            let mut active = 0;
            let mut lost = None;
            let update = settle(
                &socket,
                &mut paths,
                &mut active,
                &mut lost,
                peer,
                Instant::now(),
                &config,
            );
            (update.is_some(), active)
        };

        assert_eq!(
            settle_between(100, 20),
            (true, 1),
            "a path five times closer has to be able to win",
        );
        assert_eq!(
            settle_between(100, 90),
            (false, 0),
            "ten milliseconds on a hundred is smoothing noise, not a better path",
        );
        assert_eq!(
            settle_between(100, 80),
            (false, 0),
            "clearing the fixed margin is not enough on a slow link",
        );
        assert_eq!(
            settle_between(3, 2),
            (false, 0),
            "nor is a proportion enough when everything is within a millisecond",
        );
    }

    /// The smoother works in nanoseconds, so "has it changed at all" is true on
    /// essentially every heartbeat. A launcher subscribing to these would be
    /// told the path was ready thousands of times a session instead of once.
    #[test]
    fn a_round_trip_is_reported_when_it_would_read_differently() {
        assert!(worth_reporting(Duration::from_millis(12), None));
        assert!(!worth_reporting(
            Duration::from_micros(12_004),
            Some(Duration::from_millis(12)),
        ));
        assert!(worth_reporting(
            Duration::from_millis(15),
            Some(Duration::from_millis(12)),
        ));
        assert!(
            worth_reporting(Duration::from_millis(9), Some(Duration::from_millis(12))),
            "a path getting faster is news too",
        );
    }

    #[test]
    fn round_trip_is_smoothed_rather_than_replaced() {
        let mut path = path(PathKind::Lan, 1, true, 80);
        path.record_answer(Duration::from_millis(8));
        let smoothed = path.rtt.unwrap();
        assert!(
            smoothed > Duration::from_millis(8) && smoothed < Duration::from_millis(80),
            "one fast sample moves the estimate without replacing it: {smoothed:?}",
        );
    }

    /// Probe frames carry no proof of who sent them, and a learned address is
    /// classed by the shape of the address alone. Without this rule one ping
    /// from any reachable IPv6 address, followed by answers its sender is free
    /// to give, outranks a working punched path and takes the whole session
    /// onto an address nobody proved belonged to the peer.
    #[tokio::test]
    async fn an_address_learned_from_a_ping_cannot_take_a_working_path_away() {
        let socket = socket().await;
        let peer = peer_id();
        let config = PathConfig::default();
        let mut paths = vec![
            path(PathKind::Punched, 1, true, 20),
            Path::learned(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 2)),
                PathKind::DirectIpv6,
                Instant::now(),
            ),
        ];
        // The sender answers everything asked of it, which costs it nothing.
        for _ in 0..config.switch_confirmations {
            paths[1].record_answer(Duration::from_millis(1));
        }
        let mut active = 0;
        let mut lost = None;

        let update = settle(
            &socket,
            &mut paths,
            &mut active,
            &mut lost,
            peer,
            Instant::now(),
            &config,
        );
        assert!(
            update.is_none() && active == 0,
            "a learned address outranked the path in use",
        );

        // It is still the way back when the path in use dies, which is the job
        // it is kept for.
        paths[0].alive = false;
        let update = settle(
            &socket,
            &mut paths,
            &mut active,
            &mut lost,
            peer,
            Instant::now(),
            &config,
        );
        assert!(
            matches!(update, Some(PathUpdate::Active { .. })) && active == 1,
            "a failed path should still fall back to a learned one",
        );
    }

    /// A transaction id says which probe an answer belongs to, not that it came
    /// back the way the probe went out. Anyone who saw the ping — a carrier
    /// forwarding it, or a learned address — can otherwise keep a path that
    /// carries nothing looking healthy.
    #[tokio::test]
    async fn a_pong_from_the_wrong_address_does_not_prove_a_path() {
        let socket = socket().await;
        let local = peer_id();
        let peer = peer_id();
        let config = PathConfig::default();
        let prober = Prober {
            socket: &socket,
            local,
            peer,
            config: &config,
        };
        let mut paths = vec![path(PathKind::Punched, 1, false, 5)];
        paths[0].alive = false;
        paths[0].rtt = None;
        let mut sent = HashMap::new();
        sent.insert(
            77,
            Outstanding {
                path: 0,
                sent_at: Instant::now(),
                expires_at: Instant::now() + config.probe_timeout,
            },
        );
        let mut learned = 0;

        let elsewhere = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
        let frame = ProbeFrame {
            kind: FrameKind::Pong,
            source: peer,
            destination: local,
            transaction_id: 77,
        };
        receive(
            &prober,
            InboundProbe {
                source: elsewhere,
                frame,
                authenticated: false,
            },
            &mut paths,
            &mut sent,
            &mut learned,
        )
        .await;

        assert!(!paths[0].alive, "the path was credited for someone else");
        assert!(
            sent.contains_key(&77),
            "the probe still has to expire as the miss it is",
        );
    }

    #[test]
    fn ranking_prefers_class_first_and_round_trip_second() {
        let fast_but_worse = path(PathKind::Punched, 1, true, 5);
        let slow_but_better = path(PathKind::Lan, 2, true, 50);
        assert!(slow_but_better.rank() > fast_but_worse.rank());
        assert_eq!(path(PathKind::Lan, 3, false, 1).rank(), None);
    }
}
