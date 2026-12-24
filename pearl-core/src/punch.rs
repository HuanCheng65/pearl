use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio::time::{Instant, sleep_until};

use crate::frame::{FRAME_LEN, FrameKind, ProbeFrame, ProbeKey};
use crate::identity::NodeId;
use crate::magicsock::{InboundProbe, MagicSocket, OPENER_TTL, ProbeStream};
use crate::ports::{self, Allocation, PortExchange};
use crate::probe::{Candidate, CandidateKind, NatClass, NatProfile};

const RECV_BUFFER_LEN: usize = 1_200;
const MAX_PEER_REFLEXIVE_CANDIDATES: usize = 16;
/// How many paced probes one wake-up may release at once, on either side.
///
/// Large enough that timer granularity cannot starve the schedule — the gap
/// between probes is a couple of milliseconds, which is the same order as the
/// timer's own resolution — and small enough that the traffic never looks like
/// the burst that started this.
const MAX_PACED_BATCH: usize = 8;

/// Only one birthday phase runs at a time in this process.
///
/// Two of them at once is the fault the console makers hit at scale: on a NAT
/// that allocates sequentially, opening a batch of mappings towards one peer
/// moves the counter out from under a window being worked for another. That
/// matters to a predicted round, and more simply to everything else — this is
/// the phase that floods, and the one direction of a punch that a field run has ever
/// seen deliver was passing about one packet in a thousand, which reads as
/// policing rather than loss. Two phases at once double the rate exactly where
/// it is least affordable.
///
/// Waiting is bounded rather than open-ended, which is also what keeps a room
/// of symmetric peers from queueing into a ring: a turn that does not come in
/// time is given up, not held.
static BIRTHDAY_TURN: Semaphore = Semaphore::const_new(1);
/// The same rule for [`BirthdayRole::Both`], counted apart from the others.
///
/// Such a pair looks for a carrier while it guesses, and reaching the carrier
/// is usually a birthday phase of its own. Sharing one turn would have the
/// attempt that seldom works lock out the one that usually does. It guesses at
/// a lower rate than the others to leave room for it.
static MUTUAL_TURN: Semaphore = Semaphore::const_new(1);

/// How often a pair of predictable NATs is measured and aimed at.
const PREDICTED_ROUNDS: u32 = 3;
const PREDICTED_ROUND: Duration = Duration::from_millis(1_500);
/// How many consecutive ports each side opens around the one aimed at.
const PREDICTED_SOCKETS: usize = 128;
/// How long to wait for the peer's measurement.
const PORT_PATIENCE: Duration = Duration::from_millis(2_500);

/// Marks the probe that settles which pair of sockets a mutual phase uses.
///
/// Ordinary transaction ids are random, so none of them is this one.
const NOMINATION: u64 = u64::MAX;
const NOMINATION_INTERVAL: Duration = Duration::from_millis(50);
/// How long a nomination may go unanswered before another pair is looked for.
const NOMINATION_PATIENCE: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId([u8; 8]);

impl SessionId {
    pub fn random() -> Self {
        Self(rand::random())
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "s-")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for SessionId {
    type Err = SessionIdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let encoded = value.strip_prefix("s-").ok_or(SessionIdError)?;
        if encoded.len() != 16 || !encoded.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(SessionIdError);
        }
        let mut bytes = [0_u8; 8];
        for (index, chunk) in encoded.as_bytes().chunks_exact(2).enumerate() {
            let text = std::str::from_utf8(chunk).map_err(|_| SessionIdError)?;
            bytes[index] = u8::from_str_radix(text, 16).map_err(|_| SessionIdError)?;
        }
        Ok(Self(bytes))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionIdError;

impl fmt::Display for SessionIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("session ID must use s- followed by 16 hexadecimal characters")
    }
}

impl std::error::Error for SessionIdError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    Lan,
    DirectIpv6,
    /// A port the gateway forwards on request. Ranked above a punched path
    /// because it does not depend on the NAT still holding a mapping it made
    /// for one destination: it answers anybody, for as long as the lease runs.
    Mapped,
    Punched,
    /// Carried by a third node that can reach both ends. Ranked last: it costs
    /// that node's bandwidth and adds its round trip to ours.
    Via,
}

impl PathKind {
    pub(crate) fn priority(self) -> u8 {
        match self {
            Self::Lan => 5,
            Self::DirectIpv6 => 4,
            Self::Mapped => 3,
            Self::Punched => 2,
            Self::Via => 1,
        }
    }

    /// Whether moving between these two is a change of *kind* of path rather
    /// than a change of address.
    ///
    /// The distinction is the one that would decide whether a switch should
    /// reset the sender's congestion state. Two local addresses behave alike,
    /// so the old estimates are still roughly right and discarding them would
    /// restart from an initial window for nothing. A local address and a
    /// relayed one have nothing in common.
    pub fn crosses_classes(self, other: Self) -> bool {
        self != other
    }

    pub fn report_name(self) -> &'static str {
        match self {
            Self::Lan => "ip4",
            Self::DirectIpv6 => "ip6",
            Self::Mapped => "mapped",
            Self::Punched => "punched",
            Self::Via => "via",
        }
    }
}

/// What a punch is doing at the moment, and how far through it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PunchStage {
    /// Probing the addresses the peer published.
    Direct { candidates: usize },
    /// Holding mappings open for a peer that has to find them.
    Mappings { open: usize },
    /// Guessing which port the peer's NAT opened.
    Guessing { done: u64, total: u64 },
    /// Another peer holds the phase that can only run alone.
    Waiting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PunchProgress {
    pub peer: NodeId,
    pub stage: PunchStage,
}

/// Where the peer answered. The sockets themselves stay with the magic socket,
/// which already knows how to reach this address.
#[derive(Debug, Clone)]
pub struct PunchOutcome {
    pub peer_addr: SocketAddr,
    pub path: PathKind,
    pub rtt: Duration,
    /// Everything that was probed, including addresses the peer answered from
    /// but never announced. The resident path layer carries on working this
    /// set, so what the punch learned is not thrown away when it ends.
    pub candidates: Vec<Candidate>,
}

#[derive(Debug, Clone)]
pub struct PunchConfig {
    pub start_delay: Duration,
    pub duration: Duration,
    pub fast_phase: Duration,
    pub fast_interval: Duration,
    pub slow_interval: Duration,
    /// How long the direct window runs when guessing ports can follow it.
    ///
    /// Such a pair hardly ever settles directly: one side's announced port is
    /// not the port its probes leave from. Waiting out the whole window first
    /// was ten seconds of every one of these joins spent on the phase that does
    /// not work. The time taken off here is given to the birthday phase rather
    /// than saved, so a peer that still runs the full window first finds this
    /// side guessing for the whole of its own phase.
    pub birthday_head_start: Duration,
    pub birthday_socket_count: usize,
    pub birthday_guess_count: usize,
    pub birthday_guess_rounds: usize,
    pub birthday_initial_delay: Duration,
    pub birthday_round_interval: Duration,
    pub birthday_duration: Duration,
    /// The direct window when both sides are symmetric. Their announced ports
    /// are certain to be wrong, so it only has to settle IPv6 and local paths,
    /// and those go on being tried while guessing.
    pub mutual_head_start: Duration,
    /// How many ports each side guesses when both are symmetric.
    pub mutual_guess_count: usize,
    /// How long the EDM side keeps its probes from reaching the peer.
    pub birthday_opener_phase: Duration,
    /// Where to report what the punch is doing, if anyone is watching.
    ///
    /// A punch is eighteen seconds of silence to anybody looking at it, and
    /// the numbers that would explain the wait live in counters that only ever
    /// surfaced in the failure message. Nothing here changes what the punch
    /// does; it only says so.
    pub progress: Option<tokio::sync::mpsc::Sender<PunchProgress>>,
    /// How long to wait for another peer's birthday phase to finish.
    ///
    /// The peer on the other end of *this* punch is working to its own clock
    /// and stops when its window closes, so a turn that arrives late is a turn
    /// spent probing something that has already given up. Short enough that
    /// most of the two windows still overlap, and past it the attempt is
    /// abandoned to the next one rather than queued behind everything.
    pub birthday_queue_wait: Duration,
    /// How to trade port measurements with the peer, for NATs that can be
    /// predicted. Without it they are guessed at like any other.
    pub ports: Option<PortExchange>,
    /// The peer is already reachable through somebody else, and this is an
    /// attempt to do better while a game is running. Guessing is left out
    /// where it seldom works, since it costs hundreds of mappings each time.
    pub background: bool,
}

impl Default for PunchConfig {
    fn default() -> Self {
        Self {
            start_delay: Duration::from_millis(500),
            duration: Duration::from_secs(10),
            fast_phase: Duration::from_secs(2),
            fast_interval: Duration::from_millis(50),
            slow_interval: Duration::from_millis(200),
            birthday_head_start: Duration::from_secs(3),
            birthday_socket_count: 256,
            birthday_guess_count: 256,
            // The two birthday windows only overlap as well as `punch_go`
            // delivery allows, so both sides keep working for long enough to
            // absorb several seconds of WebSocket skew (DESIGN §4.2).
            birthday_guess_rounds: 12,
            birthday_initial_delay: Duration::from_millis(200),
            birthday_round_interval: Duration::from_millis(500),
            birthday_duration: Duration::from_secs(15),
            mutual_head_start: Duration::from_millis(1_500),
            mutual_guess_count: 2_048,
            birthday_opener_phase: Duration::from_secs(5),
            birthday_queue_wait: Duration::from_secs(2),
            progress: None,
            ports: None,
            background: false,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PunchDiagnostics {
    pub server_clock_delta_ms: i64,
    pub local_start_delay_ms: u64,
    pub sent_ipv4: u64,
    pub sent_ipv6: u64,
    pub received_ipv4: u64,
    pub received_ipv6: u64,
    pub valid_ping: u64,
    pub valid_pong: u64,
    pub learned_reflexive: u64,
    pub birthday_sockets: u64,
    pub birthday_guesses: u64,
}

impl fmt::Display for PunchDiagnostics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "sync(server_delta_ms={},local_delay_ms={}), sent(v4={},v6={}), received(v4={},v6={}), valid(ping={},pong={}), reflexive={}, birthday(sockets={},guesses={})",
            self.server_clock_delta_ms,
            self.local_start_delay_ms,
            self.sent_ipv4,
            self.sent_ipv6,
            self.received_ipv4,
            self.received_ipv6,
            self.valid_ping,
            self.valid_pong,
            self.learned_reflexive,
            self.birthday_sockets,
            self.birthday_guesses,
        )
    }
}

#[derive(Debug)]
pub enum PunchError {
    NoCandidates,
    Timeout(PunchDiagnostics),
    /// Another peer's birthday phase was still running. Waiting for it would
    /// have put this one's window past where the peer stops listening, so it
    /// gives way to the next attempt instead.
    Busy(PunchDiagnostics),
    Io(io::Error),
}

impl fmt::Display for PunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCandidates => f.write_str("peer has no candidate for an available socket"),
            Self::Timeout(diagnostics) => {
                write!(f, "UDP hole-punch window expired; {diagnostics}")
            }
            Self::Busy(diagnostics) => {
                write!(f, "another punch held the birthday phase; {diagnostics}")
            }
            Self::Io(error) => write!(f, "UDP hole-punch I/O error: {error}"),
        }
    }
}

impl std::error::Error for PunchError {}

impl From<io::Error> for PunchError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

#[derive(Debug, Clone, Copy)]
struct SentProbe {
    sent_at: Instant,
    path: PathKind,
    source: ProbeSource,
}

/// Which local socket a probe left through. The birthday sockets live outside
/// the magic socket until one of them wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeSource {
    Magic,
    Birthday(usize),
}

#[derive(Debug, Clone, Copy)]
struct BestPath {
    address: SocketAddr,
    path: PathKind,
    rtt: Duration,
    source: ProbeSource,
}

/// One-way evidence: the best address the peer has been heard from while no
/// probe of ours was ever answered.
///
/// A ping that arrives proves the peer's packets reach this machine and
/// nothing more. The pong sent back may be vanishing into a route that only
/// works one way — cross-carrier IPv6 does exactly that — so this never
/// competes with a path a pong has proven: a field run selected an IPv6 path
/// on the strength of inbound pings alone, and the QUIC handshake spent its
/// whole deadline in the dead direction while a proven IPv4 path sat unused.
/// It is what the punch settles for when the entire window ends without a
/// single answer, which is a real failure mode of its own: another field run
/// had four pings arrive, every pong sent back was lost, and the peer
/// connected while this side reported that punching had failed.
#[derive(Debug, Default)]
struct Heard(Option<BestPath>);

impl Heard {
    fn note(&mut self, candidate: BestPath) {
        let better = self
            .0
            .is_none_or(|current| candidate.path.priority() > current.path.priority());
        if better {
            self.0 = Some(candidate);
        }
    }

    fn into_fallback(self) -> Option<BestPath> {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BirthdayRole {
    Edm,
    Eim,
    /// Both sides are symmetric, and both hold mappings and guess.
    ///
    /// Where both NATs insist on the exact port they sent to, two unknown ports
    /// have to be right at once and this does not work. Many only insist on the
    /// address. There one correct guess is enough, which is no harder than
    /// having a single symmetric side, and nothing measured beforehand tells
    /// the two kinds apart reliably.
    Both,
}

/// Everything a punch needs from the session: the shared socket to send
/// through, and the stream of probe frames the socket routed to this peer.
struct Puncher<'a> {
    socket: &'a Arc<MagicSocket>,
    probes: &'a mut ProbeStream,
    local: NodeId,
    peer: NodeId,
}

impl Puncher<'_> {
    /// What to tag this punch's frames with.
    ///
    /// Normally nothing: a punch is how two nodes reach each other for the
    /// first time, so there is no connection to derive a key from yet. A peer
    /// that is being punched *again* — one that reconnected, or that a second
    /// pairing arrived for — already has one, and tagging those frames costs
    /// nothing and proves who is punching.
    fn probe_key(&self) -> Option<ProbeKey> {
        self.socket.probe_key(self.peer)
    }
}

pub async fn punch(
    socket: Arc<MagicSocket>,
    probes: &mut ProbeStream,
    local: NodeId,
    peer: NodeId,
    candidates: &[Candidate],
    start_at_unix_ms: u64,
    config: PunchConfig,
) -> Result<PunchOutcome, PunchError> {
    let unknown = NatProfile {
        class: NatClass::Unknown,
        ip6: false,
        udp_blocked: false,
        ip_stable: true,
    };
    punch_with_nat(
        socket,
        probes,
        local,
        peer,
        candidates,
        start_at_unix_ms,
        &unknown,
        &unknown,
        config,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn punch_with_nat(
    socket: Arc<MagicSocket>,
    probes: &mut ProbeStream,
    local: NodeId,
    peer: NodeId,
    candidates: &[Candidate],
    start_at_unix_ms: u64,
    local_nat: &NatProfile,
    peer_nat: &NatProfile,
    config: PunchConfig,
) -> Result<PunchOutcome, PunchError> {
    // A side that hands out a different public address per destination cannot
    // say which one our packets will arrive from — but it can say which ones
    // exist, and the probe announces every address it saw. Each is one a peer
    // can try, so they all stay in: connectivity checks settle in a couple of
    // round trips what no measurement here could have decided.
    //
    // Guessing ports is the part that genuinely stops working. It spends
    // thousands of probes on one address, and being on the wrong one costs all
    // of them with nothing learned.
    let addressable = local_nat.ip_stable && peer_nat.ip_stable;
    if !addressable {
        tracing::info!(
            %peer,
            local_ip_stable = local_nat.ip_stable,
            peer_ip_stable = peer_nat.ip_stable,
            "a NAT here uses a different public address per destination; probing \
             every address that was announced, but not guessing ports behind one",
        );
    }

    let dual_stack = socket.supports_ipv6();
    let mut candidates: Vec<_> = candidates
        .iter()
        .filter(|candidate| dual_stack || candidate.addr.is_ipv4())
        .cloned()
        .collect();
    if candidates.is_empty() {
        return Err(PunchError::NoCandidates);
    }

    debug_assert!(
        socket.is_driven(),
        "punching on a socket with no QUIC endpoint receives nothing"
    );
    if !socket.is_driven() {
        tracing::error!(
            "no QUIC endpoint is driving the session socket; no probe frame will be received"
        );
    }

    // Guessing ports only makes sense once the address they sit behind is
    // known, so an unstable address rules out the whole phase rather than
    // just its targets.
    let local_ports = match &config.ports {
        Some(exchange) if local_nat.class == NatClass::Edm => exchange.own_allocation(),
        _ => Allocation::Anywhere,
    };
    let peer_ports = match peer_nat.class {
        NatClass::Edm => ports::allocation(&candidates),
        _ => Allocation::Anywhere,
    };
    let predictable = matches!(
        (&local_ports, &peer_ports),
        (Allocation::Sequential, Allocation::Sequential)
    );
    let birthday_role = addressable
        .then(|| birthday_role(local_nat.class, peer_nat.class))
        .flatten()
        .filter(|role| {
            !config.background
                || *role != BirthdayRole::Both
                || ports::can_meet(&local_ports, &peer_ports)
        });
    // Whatever the peer said up to here is not the measurement a prediction
    // waits for.
    let mut heard_ports = config
        .ports
        .as_ref()
        .and_then(|exchange| Some(exchange.room.heard.borrow().get(&peer)?.count))
        .unwrap_or_default();
    let mut diagnostics = PunchDiagnostics {
        server_clock_delta_ms: server_clock_delta_ms(start_at_unix_ms),
        local_start_delay_ms: config.start_delay.as_millis().min(u128::from(u64::MAX)) as u64,
        ..PunchDiagnostics::default()
    };
    tracing::info!(
        %peer,
        candidates = %crate::probe::describe_candidates(&candidates),
        ?local_nat,
        ?peer_nat,
        ?birthday_role,
        ?local_ports,
        ?peer_ports,
        "starting hole punch"
    );
    // A fixed delay from this side's own `punch_go`, not a schedule against the
    // agreed start. Both sides get the message within a few hundred
    // milliseconds of each other and the windows are seconds long, so the
    // overlap is comfortable — while scheduling against the server's clock
    // would put the whole window in the wrong place on a machine whose own
    // clock is off, turning a punch that works into one that cannot. The agreed
    // time is kept as a measurement of that skew rather than a promise to
    // honour it; `server_clock_delta_ms` is where it shows up.
    let mut puncher = Puncher {
        socket: &socket,
        probes,
        local,
        peer,
    };
    open_local_nat(&puncher, &candidates, config.start_delay).await;

    let mut heard = Heard::default();
    let direct = match birthday_role {
        Some(BirthdayRole::Both) => config.duration.min(config.mutual_head_start),
        Some(_) => config.duration.min(config.birthday_head_start),
        None if config.background => config.duration.min(config.birthday_head_start),
        None => config.duration,
    };
    if let Some(best) = direct_window(
        &mut puncher,
        &mut candidates,
        &config,
        direct,
        &mut heard,
        &mut diagnostics,
    )
    .await
    {
        return Ok(outcome(best, &candidates));
    }

    tracing::warn!(%peer, %diagnostics, "no direct path was proven inside the window");
    let Some(role) = birthday_role else {
        return settle_for_heard(heard, &candidates, diagnostics);
    };

    // One birthday phase at a time, and only the phase — the direct window
    // above sends a handful of packets a round and costs nothing to overlap.
    report(&puncher, &config, PunchStage::Waiting);
    let turns = match role {
        BirthdayRole::Both => &MUTUAL_TURN,
        BirthdayRole::Edm | BirthdayRole::Eim => &BIRTHDAY_TURN,
    };
    let turn = tokio::time::timeout(config.birthday_queue_wait, turns.acquire()).await;
    let Ok(Ok(_turn)) = turn else {
        tracing::info!(
            %peer,
            "another peer's birthday phase is still running; leaving this one to the next attempt",
        );
        return Err(PunchError::Busy(diagnostics));
    };

    let proven = match role {
        BirthdayRole::Edm => {
            birthday_edm(
                &mut puncher,
                &mut candidates,
                &config,
                &mut heard,
                &mut diagnostics,
            )
            .await?
        }
        BirthdayRole::Eim => {
            birthday_eim(
                &mut puncher,
                &mut candidates,
                &peer_ports,
                &config,
                &mut heard,
                &mut diagnostics,
            )
            .await
        }
        BirthdayRole::Both => {
            let mut proven = None;
            if predictable {
                proven = birthday_predicted(
                    &mut puncher,
                    &mut candidates,
                    &mut heard_ports,
                    &config,
                    &mut heard,
                    &mut diagnostics,
                )
                .await?;
            }
            if proven.is_none() && !(config.background && predictable) {
                proven = birthday_mutual(
                    &mut puncher,
                    &mut candidates,
                    (&local_ports, &peer_ports),
                    &config,
                    &mut heard,
                    &mut diagnostics,
                )
                .await?;
            }
            proven
        }
    };
    match proven {
        Some(best) => Ok(outcome(best, &candidates)),
        None => settle_for_heard(heard, &candidates, diagnostics),
    }
}

/// How many times the local NAT is opened before anything is sent for real.
const OPENER_ROUNDS: u32 = 3;

/// Spends the wait before the direct window opening this side's own NAT.
///
/// See [`MagicSocket::send_opener`] for what goes wrong without it. The two
/// sides start as far apart as signaling delivers their commands, so the later
/// one has to have opened its NAT by the time the earlier one's first real
/// probe lands; the wait is there anyway and covers that difference.
async fn open_local_nat(puncher: &Puncher<'_>, candidates: &[Candidate], wait: Duration) {
    let frame = ProbeFrame::ping(puncher.local, puncher.peer, rand::random())
        .encode(puncher.probe_key().as_ref());
    for _ in 0..OPENER_ROUNDS {
        for candidate in candidates {
            // A local address is not behind anyone's NAT.
            if matches!(candidate.kind, CandidateKind::Stun | CandidateKind::Mapped) {
                puncher.socket.send_opener(candidate.addr, &frame);
            }
        }
        tokio::time::sleep(wait / OPENER_ROUNDS).await;
    }
}

/// Probes every candidate until a pong proves one, and returns it at once.
///
/// The first completed round trip ends the window: choosing a *better* path
/// is the resident path layer's job (DESIGN §5.0), done underneath the QUIC
/// connection after it exists. Waiting here for a higher class to answer
/// would keep the player staring at "connecting" over a path that already
/// works — and, worse, meant trusting whatever ranking this one window could
/// improvise from partial evidence.
async fn direct_window(
    puncher: &mut Puncher<'_>,
    candidates: &mut Vec<Candidate>,
    config: &PunchConfig,
    window: Duration,
    heard: &mut Heard,
    diagnostics: &mut PunchDiagnostics,
) -> Option<BestPath> {
    report(
        puncher,
        config,
        PunchStage::Direct {
            candidates: candidates.len(),
        },
    );
    let started = Instant::now();
    let deadline = started + window;
    let mut next_send = started;
    let mut sent = HashMap::<u64, SentProbe>::new();
    let mut peer_reflexive_count = 0;

    loop {
        tokio::select! {
            _ = sleep_until(next_send.min(deadline)) => {
                let now = Instant::now();
                if now >= deadline {
                    return None;
                }
                if now >= next_send {
                    for candidate in candidates.iter() {
                        send_probe(
                            puncher,
                            candidate.addr,
                            path_for_candidate(candidate),
                            &mut sent,
                            diagnostics,
                        )
                        .await;
                    }
                    let interval = if now.duration_since(started) < config.fast_phase {
                        config.fast_interval
                    } else {
                        config.slow_interval
                    };
                    next_send = now + interval;
                }
            }
            inbound = puncher.probes.recv() => {
                let inbound = inbound?;
                let proven = handle_probe(
                    puncher,
                    inbound,
                    &mut sent,
                    heard,
                    candidates,
                    &mut peer_reflexive_count,
                    diagnostics,
                )
                .await;
                if proven.is_some() {
                    return proven;
                }
            }
        }
    }
}

fn outcome(best: BestPath, candidates: &[Candidate]) -> PunchOutcome {
    tracing::info!(
        peer_addr = %best.address,
        path = ?best.path,
        rtt_ms = best.rtt.as_millis(),
        "selected direct path"
    );
    PunchOutcome {
        peer_addr: best.address,
        path: best.path,
        rtt: best.rtt,
        candidates: candidates.to_vec(),
    }
}

/// What the punch returns when its whole window produced no pong at all.
///
/// Only now is one-way evidence worth acting on: the peer may genuinely be
/// reachable while every answer it sends is being lost, and handing QUIC the
/// address it was heard from is the one way left to find out. The round trip
/// is unknown, so it is left at zero for the path layer's first heartbeat to
/// measure.
fn settle_for_heard(
    heard: Heard,
    candidates: &[Candidate],
    diagnostics: PunchDiagnostics,
) -> Result<PunchOutcome, PunchError> {
    match heard.into_fallback() {
        Some(best) => {
            tracing::info!(
                peer_addr = %best.address,
                "no probe of ours was answered; taking the address the peer was heard from"
            );
            Ok(outcome(best, candidates))
        }
        None => Err(PunchError::Timeout(diagnostics)),
    }
}

fn birthday_role(local: NatClass, peer: NatClass) -> Option<BirthdayRole> {
    match (local, peer) {
        (NatClass::Edm, NatClass::Eim | NatClass::None) => Some(BirthdayRole::Edm),
        (NatClass::Eim | NatClass::None, NatClass::Edm) => Some(BirthdayRole::Eim),
        (NatClass::Edm, NatClass::Edm) => Some(BirthdayRole::Both),
        _ => None,
    }
}

/// How many times the whole set of mappings is refreshed inside the window.
///
/// The two are configured separately, so this recovers the round count the
/// window implies rather than adding a third setting that could disagree with
/// them.
fn rounds_in(window: Duration, interval: Duration) -> usize {
    if interval.is_zero() {
        return 1;
    }
    usize::try_from(window.as_nanos() / interval.as_nanos())
        .unwrap_or(usize::MAX)
        .max(1)
}

/// Opens as many throwaway sockets as the machine allows, up to `count`.
async fn birthday_sockets(count: usize) -> Result<Vec<UdpSocket>, PunchError> {
    let mut sockets = Vec::with_capacity(count);
    for _ in 0..count {
        match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await {
            Ok(socket) => sockets.push(socket),
            Err(error) if sockets.is_empty() => return Err(PunchError::Io(error)),
            Err(_) => break,
        }
    }
    Ok(sockets)
}

async fn birthday_edm(
    puncher: &mut Puncher<'_>,
    candidates: &mut Vec<Candidate>,
    config: &PunchConfig,
    heard: &mut Heard,
    diagnostics: &mut PunchDiagnostics,
) -> Result<Option<BestPath>, PunchError> {
    let targets = stun_ipv4_targets(candidates);
    if targets.is_empty() || config.birthday_socket_count == 0 {
        return Ok(None);
    }

    let sockets = birthday_sockets(config.birthday_socket_count).await?;
    diagnostics.birthday_sockets = sockets.len().try_into().unwrap_or(u64::MAX);
    report(
        puncher,
        config,
        PunchStage::Mappings {
            open: sockets.len(),
        },
    );
    tracing::info!(
        sockets = sockets.len(),
        targets = targets.len(),
        "opening birthday mappings as the EDM side"
    );

    birthday_edm_with_sockets(
        puncher,
        sockets,
        candidates,
        &targets,
        config,
        heard,
        diagnostics,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn birthday_edm_with_sockets(
    puncher: &mut Puncher<'_>,
    mut sockets: Vec<UdpSocket>,
    candidates: &mut Vec<Candidate>,
    targets: &[SocketAddr],
    config: &PunchConfig,
    heard: &mut Heard,
    diagnostics: &mut PunchDiagnostics,
) -> Result<Option<BestPath>, PunchError> {
    if sockets.is_empty() || targets.is_empty() {
        return Ok(None);
    }

    let started = Instant::now();
    let deadline = started + config.birthday_duration;
    let mut sent = HashMap::<u64, SentProbe>::new();
    let mut reciprocal_sources = HashSet::new();
    let mut receive = RoundRobinReceive::default();
    let mut peer_reflexive_count = 0;

    // Every probe of the phase owns an instant, the same shape the guessing
    // side uses. Firing all the sockets back to back once a round put a few
    // hundred packets on the wire from one address in an instant, sixteen
    // times over. That is the direction of this pair that actually delivers —
    // a field run had the peer answer a probe of ours and declare the path
    // ready, while not one of its own guesses ever landed here — and it
    // delivered four packets in roughly four thousand. Pacing the side that
    // works was the half of this fix that got left out.
    //
    // The volume is unchanged, and the sockets are walked in order, so a full
    // sweep still finishes inside the first round and every mapping exists as
    // early as it did before.
    // Nothing reaches the peer to begin with. Its router may record what it did
    // not ask for, and one guess that runs into such a record is moved to
    // another port along with every guess after it, since the router keeps
    // giving one local port the same public one. The probes that do arrive are
    // what connects a peer whose NAT lets anyone in but whose guesses are lost,
    // so they follow once the guesses have had their chance.
    let openers_until = started
        + config
            .birthday_opener_phase
            .min(config.birthday_duration / 3);
    let socket_count = sockets.len();
    let rounds = rounds_in(config.birthday_duration, config.birthday_round_interval);
    let total = socket_count
        .saturating_mul(targets.len())
        .saturating_mul(rounds);
    let pace = config
        .birthday_duration
        .checked_div(u32::try_from(total).unwrap_or(u32::MAX).max(1))
        .unwrap_or(config.birthday_duration);
    let due_at = |index: usize| started + pace * u32::try_from(index).unwrap_or(u32::MAX);
    let mut fired = 0;

    loop {
        let pending = if fired < total {
            due_at(fired)
        } else {
            deadline
        };
        tokio::select! {
            _ = sleep_until(pending.min(deadline)) => {
                let now = Instant::now();
                if now >= deadline {
                    return Ok(None);
                }
                // Whatever is due goes out, but never more than a batch at a
                // time: paying a long debt all at once would put back the very
                // burst this schedule exists to avoid.
                let mut released = 0;
                while fired < total && now >= due_at(fired) && released < MAX_PACED_BATCH {
                    let index = fired % socket_count;
                    let target = targets[(fired / socket_count) % targets.len()];
                    let reach = if now < openers_until {
                        Reach::LocalNat
                    } else {
                        Reach::Peer
                    };
                    send_birthday_probe(
                        puncher, &sockets[index], index, target, reach, &mut sent, diagnostics,
                    ).await;
                    fired += 1;
                    released += 1;
                }
            }
            // The peer may still complete an ordinary path while this side
            // works the mapping problem, so the shared socket stays in play.
            inbound = puncher.probes.recv() => {
                let Some(inbound) = inbound else { return Ok(None) };
                let proven = handle_probe(
                    puncher,
                    inbound,
                    &mut sent,
                    heard,
                    candidates,
                    &mut peer_reflexive_count,
                    diagnostics,
                )
                .await;
                if let Some(best) = proven {
                    return Ok(Some(adopt_if_birthday(puncher, &mut sockets, best)?));
                }
            }
            received = receive.next(&sockets) => {
                let (index, length, source) = received?;
                diagnostics.received_ipv4 += 1;
                // These arrive on throwaway sockets rather than through the
                // magic socket, so the same rule about what counts as proof has
                // to be applied here by hand.
                let key = puncher.probe_key();
                let Some((frame, authenticated)) =
                    ProbeFrame::decode(&receive.buffer[..length], key.as_ref())
                else {
                    continue;
                };
                if frame.source != puncher.peer || frame.destination != puncher.local {
                    continue;
                }
                if !puncher.socket.accepts_probe(frame.source, authenticated) {
                    continue;
                }

                match frame.kind {
                    FrameKind::Ping => {
                        diagnostics.valid_ping += 1;
                        let pong = frame.pong(puncher.local).encode(key.as_ref());
                        // Best effort, like every other send here: a mapping
                        // that refuses one packet has not ended the punch.
                        if sockets[index].send_to(&pong, source).await.is_ok() {
                            count_sent(diagnostics, source);
                        }

                        if reciprocal_sources.insert((index, source)) {
                            send_birthday_probe(
                                puncher, &sockets[index], index, source, Reach::Peer,
                                &mut sent, diagnostics,
                            ).await;
                            diagnostics.learned_reflexive += 1;
                        }
                    }
                    FrameKind::Pong => {
                        diagnostics.valid_pong += 1;
                        let Some(probe) = sent.remove(&frame.transaction_id) else {
                            continue;
                        };
                        let best = BestPath {
                            address: source,
                            path: PathKind::Punched,
                            rtt: probe.sent_at.elapsed(),
                            source: probe.source,
                        };
                        return Ok(Some(adopt_if_birthday(puncher, &mut sockets, best)?));
                    }
                }
            }
        }
    }
}

/// Punches between two symmetric NATs that each count their ports.
///
/// Both sides measure where their counter is, tell each other, and then open a
/// run of ports towards the place the other's run is about to pass through.
/// The mapping the peer aimed at is then among those opened towards the mapping
/// aimed at here, which is what even a NAT that checks the exact port lets in.
async fn birthday_predicted(
    puncher: &mut Puncher<'_>,
    candidates: &mut Vec<Candidate>,
    heard_ports: &mut u64,
    config: &PunchConfig,
    heard: &mut Heard,
    diagnostics: &mut PunchDiagnostics,
) -> Result<Option<BestPath>, PunchError> {
    let Some(mut exchange) = config.ports.clone() else {
        return Ok(None);
    };
    let round = PunchConfig {
        birthday_duration: PREDICTED_ROUND,
        ..config.clone()
    };
    let peer = puncher.peer;
    for attempt in 1..=PREDICTED_ROUNDS {
        // The addresses that need no prediction go on being tried meanwhile.
        let target = tokio::select! {
            best = direct_window(
                puncher, candidates, config, PORT_PATIENCE * 2, heard, diagnostics,
            ) => return Ok(best),
            target = exchange.trade(peer, heard_ports, PORT_PATIENCE) => target,
        };
        let Some(target) = target else {
            tracing::info!(attempt, "the peer did not say where its port counter is");
            return Ok(None);
        };
        tracing::info!(attempt, %target, "aiming where the peer's port counter is headed");
        let sockets = birthday_sockets(PREDICTED_SOCKETS).await?;
        diagnostics.birthday_sockets = sockets.len().try_into().unwrap_or(u64::MAX);
        // Twice around, since either probe of the one pair that fits may be lost.
        let aimed = vec![target; sockets.len() * 2];
        let best = birthday_mutual_with_sockets(
            puncher,
            sockets,
            candidates,
            &aimed,
            &round,
            heard,
            diagnostics,
        )
        .await?;
        if best.is_some() {
            return Ok(best);
        }
    }
    Ok(None)
}

async fn birthday_mutual(
    puncher: &mut Puncher<'_>,
    candidates: &mut Vec<Candidate>,
    (local_ports, peer_ports): (&Allocation, &Allocation),
    config: &PunchConfig,
    heard: &mut Heard,
    diagnostics: &mut PunchDiagnostics,
) -> Result<Option<BestPath>, PunchError> {
    let peer_ips = stun_ipv4_addresses(candidates);
    if peer_ips.is_empty() || config.birthday_socket_count == 0 || config.mutual_guess_count == 0 {
        return Ok(None);
    }
    let sockets = birthday_sockets(config.birthday_socket_count).await?;
    let count = match local_ports {
        // Every guess takes a port, and this machine's other traffic lives in
        // the same block.
        Allocation::Block(block) => config.mutual_guess_count.min(ports::capacity(block)),
        _ => config.mutual_guess_count,
    };
    let certain = matches!(local_ports, Allocation::Block(_));
    let guesses = guess_addresses(&peer_ips, peer_ports, count, certain);
    diagnostics.birthday_sockets = sockets.len().try_into().unwrap_or(u64::MAX);
    tracing::info!(
        sockets = sockets.len(),
        guesses = guesses.len(),
        "guessing peer mappings with both sides symmetric"
    );
    birthday_mutual_with_sockets(
        puncher,
        sockets,
        candidates,
        &guesses,
        config,
        heard,
        diagnostics,
    )
    .await
}

/// Guesses from many sockets at once, so that every guess is also a mapping
/// for the peer to hit.
///
/// Either side's guess can land, and with both guessing two of them may land
/// at about the same time. Were each side to keep its own first answer they
/// could settle on different pairs of sockets and close the ones the other had
/// chosen, so the side with the lower node id decides: it nominates a pair that
/// answered, and the other side takes whichever pair is nominated.
#[allow(clippy::too_many_arguments)]
async fn birthday_mutual_with_sockets(
    puncher: &mut Puncher<'_>,
    mut sockets: Vec<UdpSocket>,
    candidates: &mut Vec<Candidate>,
    guesses: &[SocketAddr],
    config: &PunchConfig,
    heard: &mut Heard,
    diagnostics: &mut PunchDiagnostics,
) -> Result<Option<BestPath>, PunchError> {
    if sockets.is_empty() {
        return Ok(None);
    }
    let decides = puncher.local.as_bytes() < puncher.peer.as_bytes();
    let started = Instant::now();
    let deadline = started + config.birthday_duration;
    let pace = guess_window(config)
        .checked_div(u32::try_from(guesses.len()).unwrap_or(u32::MAX).max(1))
        .unwrap_or_default();
    let due_at = |index: usize| started + pace * u32::try_from(index).unwrap_or(u32::MAX);
    let mut fired = 0;
    let mut next_announced = started;
    let mut sent = HashMap::<u64, SentProbe>::new();
    let mut reciprocal_sources = HashSet::new();
    let mut receive = RoundRobinReceive::default();
    let mut peer_reflexive_count = 0;
    let mut nominee: Option<Nominee> = None;
    let mut measured = Duration::ZERO;

    loop {
        let mut wake = next_announced.min(deadline);
        if fired < guesses.len() {
            wake = wake.min(due_at(fired));
        }
        if let Some(nominee) = &nominee {
            wake = wake.min(nominee.next);
        }
        tokio::select! {
            _ = sleep_until(wake) => {
                let now = Instant::now();
                if now >= deadline {
                    return Ok(None);
                }
                // IPv6 and local addresses do not depend on guessing, and the
                // direct window before this was short.
                if now >= next_announced {
                    for candidate in candidates.iter() {
                        send_probe(
                            puncher,
                            candidate.addr,
                            path_for_candidate(candidate),
                            &mut sent,
                            diagnostics,
                        )
                        .await;
                    }
                    next_announced = now + config.birthday_round_interval;
                }
                if let Some(chosen) = nominee.as_mut().filter(|chosen| now >= chosen.next) {
                    if now >= chosen.until {
                        nominee = None;
                    } else {
                        nominate(puncher, &sockets[chosen.index], chosen.best.address).await;
                        chosen.next = now + NOMINATION_INTERVAL;
                    }
                }
                let mut released = 0;
                while fired < guesses.len() && now >= due_at(fired) && released < MAX_PACED_BATCH {
                    let index = fired % sockets.len();
                    send_birthday_probe(
                        puncher, &sockets[index], index, guesses[fired], Reach::Peer,
                        &mut sent, diagnostics,
                    ).await;
                    diagnostics.birthday_guesses += 1;
                    fired += 1;
                    released += 1;
                }
                report(puncher, config, PunchStage::Guessing {
                    done: fired as u64,
                    total: guesses.len() as u64,
                });
            }
            inbound = puncher.probes.recv() => {
                let Some(inbound) = inbound else { return Ok(None) };
                let proven = handle_probe(
                    puncher,
                    inbound,
                    &mut sent,
                    heard,
                    candidates,
                    &mut peer_reflexive_count,
                    diagnostics,
                )
                .await;
                if let Some(best) = proven
                    && matches!(best.source, ProbeSource::Magic)
                {
                    return Ok(Some(best));
                }
            }
            received = receive.next(&sockets) => {
                let (index, length, source) = received?;
                diagnostics.received_ipv4 += 1;
                let key = puncher.probe_key();
                let Some((frame, authenticated)) =
                    ProbeFrame::decode(&receive.buffer[..length], key.as_ref())
                else {
                    continue;
                };
                if frame.source != puncher.peer
                    || frame.destination != puncher.local
                    || !puncher.socket.accepts_probe(frame.source, authenticated)
                {
                    continue;
                }
                match frame.kind {
                    FrameKind::Ping => {
                        diagnostics.valid_ping += 1;
                        let pong = frame.pong(puncher.local).encode(key.as_ref());
                        if sockets[index].send_to(&pong, source).await.is_ok() {
                            count_sent(diagnostics, source);
                        }
                        if frame.transaction_id == NOMINATION {
                            if decides {
                                continue;
                            }
                            let best = BestPath {
                                address: source,
                                path: PathKind::Punched,
                                rtt: measured,
                                source: ProbeSource::Birthday(index),
                            };
                            return Ok(Some(adopt_if_birthday(puncher, &mut sockets, best)?));
                        }
                        // Being heard is not being answered: the deciding side
                        // still has to see its own probe come back.
                        if reciprocal_sources.insert((index, source)) {
                            send_birthday_probe(
                                puncher, &sockets[index], index, source, Reach::Peer,
                                &mut sent, diagnostics,
                            ).await;
                            diagnostics.learned_reflexive += 1;
                        }
                    }
                    FrameKind::Pong if frame.transaction_id == NOMINATION => {
                        if let Some(chosen) =
                            nominee.take_if(|chosen| chosen.index == index && chosen.best.address == source)
                        {
                            return Ok(Some(adopt_if_birthday(puncher, &mut sockets, chosen.best)?));
                        }
                    }
                    FrameKind::Pong => {
                        diagnostics.valid_pong += 1;
                        let Some(probe) = sent.remove(&frame.transaction_id) else {
                            continue;
                        };
                        measured = probe.sent_at.elapsed();
                        if !decides {
                            // The peer may not have heard this pair at all, and
                            // it is the one that has to nominate it.
                            send_birthday_probe(
                                puncher, &sockets[index], index, source, Reach::Peer,
                                &mut sent, diagnostics,
                            ).await;
                            continue;
                        }
                        if nominee.is_none() {
                            let now = Instant::now();
                            nominate(puncher, &sockets[index], source).await;
                            nominee = Some(Nominee {
                                index,
                                best: BestPath {
                                    address: source,
                                    path: PathKind::Punched,
                                    rtt: measured,
                                    source: ProbeSource::Birthday(index),
                                },
                                next: now + NOMINATION_INTERVAL,
                                until: now + NOMINATION_PATIENCE,
                            });
                        }
                    }
                }
            }
        }
    }
}

/// The pair of sockets the deciding side has asked the other to settle on.
struct Nominee {
    index: usize,
    best: BestPath,
    next: Instant,
    until: Instant,
}

async fn nominate(puncher: &Puncher<'_>, socket: &UdpSocket, address: SocketAddr) {
    let frame = ProbeFrame::ping(puncher.local, puncher.peer, NOMINATION);
    let _ = socket
        .send_to(&frame.encode(puncher.probe_key().as_ref()), address)
        .await;
}

/// Moves a winning birthday socket into the magic socket. Only that socket
/// carries a mapping the peer can reach, so QUIC has to send through it too.
fn adopt_if_birthday(
    puncher: &Puncher<'_>,
    sockets: &mut Vec<UdpSocket>,
    best: BestPath,
) -> Result<BestPath, PunchError> {
    if let ProbeSource::Birthday(index) = best.source {
        tracing::info!(
            peer_addr = %best.address,
            rtt_ms = best.rtt.as_millis(),
            "selected a birthday mapping"
        );
        puncher
            .socket
            .adopt(puncher.peer, sockets.swap_remove(index), best.address)?;
    }
    Ok(best)
}

/// How far a birthday probe is meant to get.
#[derive(Clone, Copy)]
enum Reach {
    Peer,
    /// Past this side's own NATs and no further; see [`OPENER_TTL`].
    LocalNat,
}

#[allow(clippy::too_many_arguments)]
async fn send_birthday_probe(
    puncher: &Puncher<'_>,
    socket: &UdpSocket,
    index: usize,
    address: SocketAddr,
    reach: Reach,
    sent: &mut HashMap<u64, SentProbe>,
    diagnostics: &mut PunchDiagnostics,
) {
    let transaction_id = rand::random::<u64>();
    let frame = ProbeFrame::ping(puncher.local, puncher.peer, transaction_id);
    let usual = match reach {
        Reach::Peer => None,
        Reach::LocalNat => socket.ttl().ok(),
    };
    if usual.is_some() && socket.set_ttl(OPENER_TTL).is_err() {
        return;
    }
    let delivered = socket
        .send_to(&frame.encode(puncher.probe_key().as_ref()), address)
        .await
        .is_ok();
    // Restored at once: an answer to whatever this socket hears next has to
    // reach the peer.
    if let Some(usual) = usual {
        let _ = socket.set_ttl(usual);
    }
    if delivered {
        count_sent(diagnostics, address);
        sent.insert(
            transaction_id,
            SentProbe {
                sent_at: Instant::now(),
                path: PathKind::Punched,
                source: ProbeSource::Birthday(index),
            },
        );
    }
}

/// Receives from whichever of the birthday sockets has a datagram ready.
///
/// The obvious spelling — a `FuturesUnordered` of `recv_from` futures — builds
/// and tears down one future and one buffer per socket for every single packet.
/// Polling the sockets directly registers the same wakers with no allocation,
/// and a rotating start index keeps a chatty socket from starving the rest.
#[derive(Debug)]
struct RoundRobinReceive {
    buffer: [u8; RECV_BUFFER_LEN],
    next: usize,
}

impl Default for RoundRobinReceive {
    fn default() -> Self {
        Self {
            buffer: [0_u8; RECV_BUFFER_LEN],
            next: 0,
        }
    }
}

impl RoundRobinReceive {
    async fn next(&mut self, sockets: &[UdpSocket]) -> io::Result<(usize, usize, SocketAddr)> {
        if sockets.is_empty() {
            return std::future::pending().await;
        }
        let start = self.next % sockets.len();
        let buffer = &mut self.buffer;
        let received = std::future::poll_fn(|cx| {
            let mut refused = None;
            let mut refusals = 0;
            for offset in 0..sockets.len() {
                let index = (start + offset) % sockets.len();
                let mut read = ReadBuf::new(&mut buffer[..]);
                match sockets[index].poll_recv_from(cx, &mut read) {
                    Poll::Ready(Ok(source)) => {
                        return Poll::Ready(Ok((index, read.filled().len(), source)));
                    }
                    // One socket's error is not the phase's. Windows reports an
                    // earlier ICMP rejection on the next read of an unconnected
                    // socket, and probing a mapping the peer has not opened yet
                    // is the ordinary state of a punch — so treating it as
                    // fatal threw away every mapping already opened, in the
                    // phase that field runs showed does the most work.
                    Poll::Ready(Err(error)) => {
                        refused = Some(error);
                        refusals += 1;
                    }
                    Poll::Pending => {}
                }
            }
            match refused {
                // Every socket at once is a different thing, and there would be
                // no waker registered to bring us back if we waited on it.
                Some(error) if refusals == sockets.len() => Poll::Ready(Err(error)),
                _ => Poll::Pending,
            }
        })
        .await?;
        self.next = received.0.wrapping_add(1);
        Ok(received)
    }
}

/// How long the guesses are spread over: the whole phase, less a tail for the
/// last of them to be answered in.
///
/// The peer may reach its own phase well after this side does, so guesses
/// packed into the front would be spent before there was a mapping to hit.
fn guess_window(config: &PunchConfig) -> Duration {
    config
        .birthday_duration
        .saturating_sub(config.birthday_initial_delay)
        .saturating_sub(config.birthday_duration / 10)
}

async fn birthday_eim(
    puncher: &mut Puncher<'_>,
    candidates: &mut Vec<Candidate>,
    peer_ports: &Allocation,
    config: &PunchConfig,
    heard: &mut Heard,
    diagnostics: &mut PunchDiagnostics,
) -> Option<BestPath> {
    let peer_ips = stun_ipv4_addresses(candidates);
    if peer_ips.is_empty() || config.birthday_guess_count == 0 || config.birthday_guess_rounds == 0
    {
        return None;
    }

    let count = config.birthday_guess_rounds * config.birthday_guess_count * peer_ips.len();
    let guesses = guess_addresses(&peer_ips, peer_ports, count, false);
    let window = guess_window(config);
    tracing::info!(
        guesses = guesses.len(),
        window_ms = window.as_millis(),
        "guessing peer mappings as the EIM side"
    );
    birthday_eim_paced(
        puncher,
        candidates,
        guesses,
        window,
        config,
        heard,
        diagnostics,
    )
    .await
}

/// Sends the guesses one at a time, evenly spread across `window`.
///
/// A round's worth of guesses fired back to back is indistinguishable from a
/// port scan — one source, hundreds of destination ports, no gaps — and that
/// is what consumer routers and carrier NAT drop or rate-limit first. It also
/// asks the local NAT for hundreds of session table entries at once. Neither
/// shows up as an error: `send_to` reports success and the packets are gone.
/// Field testing found 3072 guesses arriving as zero packets at a peer that
/// had its mappings open the whole time.
///
/// The total number of guesses and the time they span are unchanged; only the
/// shape is. Success depends on how many guesses land inside the peer's
/// window, so trading burst for an even rate costs nothing in probability.
#[allow(clippy::too_many_arguments)]
async fn birthday_eim_paced(
    puncher: &mut Puncher<'_>,
    candidates: &mut Vec<Candidate>,
    guesses: Vec<SocketAddr>,
    window: Duration,
    config: &PunchConfig,
    heard: &mut Heard,
    diagnostics: &mut PunchDiagnostics,
) -> Option<BestPath> {
    let started = Instant::now();
    let deadline = started + config.birthday_duration;
    let pace = window
        .checked_div(guesses.len().max(1) as u32)
        .unwrap_or(window);
    // An absolute schedule rather than a running "now + pace". Each guess owns
    // an instant, so a late wake-up catches up on the next one instead of
    // losing what it owed: pacing off `now` quietly dropped a third of the
    // guesses in a field run, because at two milliseconds apart the timer's
    // own granularity is most of the interval.
    let first_guess = started + config.birthday_initial_delay;
    let due_at = |index: usize| first_guess + pace * index as u32;
    let mut next_announced = started;
    let mut fired = 0;
    let mut sent = HashMap::<u64, SentProbe>::new();
    let mut peer_reflexive_count = 0;

    loop {
        let pending = if fired < guesses.len() {
            due_at(fired).min(next_announced)
        } else {
            next_announced
        };
        tokio::select! {
            _ = sleep_until(pending.min(deadline)) => {
                let now = Instant::now();
                if now >= deadline {
                    return None;
                }

                // The peer's announced addresses stay in rotation. Guessing
                // replaces nothing: the direct window may have failed only
                // because the peer had not started sending yet, and a handful
                // of packets a round is nothing beside the guesses. Dropping
                // them here once cost a run its connection — the peer's own
                // pings arrived from an address already on this list, so
                // nothing was learned as peer-reflexive and no probe of ours
                // was outstanding to be answered.
                if now >= next_announced {
                    for candidate in candidates.iter() {
                        send_probe(
                            puncher,
                            candidate.addr,
                            path_for_candidate(candidate),
                            &mut sent,
                            diagnostics,
                        )
                        .await;
                    }
                    next_announced = now + config.birthday_round_interval;
                }

                // Whatever is due goes out, but never more than a batch at a
                // time: paying a long debt all at once would put back the
                // burst this pacing exists to avoid.
                let mut released = 0;
                while fired < guesses.len() && now >= due_at(fired) && released < MAX_PACED_BATCH {
                    send_probe(
                        puncher,
                        guesses[fired],
                        PathKind::Punched,
                        &mut sent,
                        diagnostics,
                    )
                    .await;
                    diagnostics.birthday_guesses += 1;
                    fired += 1;
                    released += 1;
                }
                // Once per wake-up rather than once per guess: the schedule
                // releases a batch at a time and nobody can read faster.
                report(
                    puncher,
                    config,
                    PunchStage::Guessing {
                        done: fired as u64,
                        total: guesses.len() as u64,
                    },
                );
            }
            inbound = puncher.probes.recv() => {
                let inbound = inbound?;
                let proven = handle_probe(
                    puncher,
                    inbound,
                    &mut sent,
                    heard,
                    candidates,
                    &mut peer_reflexive_count,
                    diagnostics,
                )
                .await;
                if proven.is_some() {
                    return proven;
                }
            }
        }
    }
}

fn stun_ipv4_targets(candidates: &[Candidate]) -> Vec<SocketAddr> {
    candidates
        .iter()
        .filter(|candidate| candidate.kind == CandidateKind::Stun && candidate.addr.is_ipv4())
        .map(|candidate| candidate.addr)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect()
}

fn stun_ipv4_addresses(candidates: &[Candidate]) -> Vec<Ipv4Addr> {
    candidates
        .iter()
        .filter_map(|candidate| match (candidate.kind, candidate.addr.ip()) {
            (CandidateKind::Stun, IpAddr::V4(address)) => Some(address),
            _ => None,
        })
        .collect::<HashSet<_>>()
        .into_iter()
        .collect()
}

/// `count` addresses to try at a peer, shared among its public addresses.
fn guess_addresses(
    addresses: &[Ipv4Addr],
    allocation: &Allocation,
    count: usize,
    certain: bool,
) -> Vec<SocketAddr> {
    ports::guesses(allocation, count, certain)
        .into_iter()
        .zip(addresses.iter().cycle())
        .map(|(port, address)| SocketAddr::from((*address, port)))
        .collect()
}

fn server_clock_delta_ms(start_at_unix_ms: u64) -> i64 {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    if start_at_unix_ms >= now_ms {
        start_at_unix_ms.saturating_sub(now_ms).min(i64::MAX as u64) as i64
    } else {
        -(now_ms.saturating_sub(start_at_unix_ms).min(i64::MAX as u64) as i64)
    }
}

/// Says what is happening, and never waits to. A display that missed an update
/// shows a stale count for a moment; a punch that blocked on one would miss
/// the window it is reporting on.
fn report(puncher: &Puncher<'_>, config: &PunchConfig, stage: PunchStage) {
    if let Some(progress) = config.progress.as_ref() {
        let _ = progress.try_send(PunchProgress {
            peer: puncher.peer,
            stage,
        });
    }
}

async fn send_probe(
    puncher: &Puncher<'_>,
    address: SocketAddr,
    path: PathKind,
    sent: &mut HashMap<u64, SentProbe>,
    diagnostics: &mut PunchDiagnostics,
) {
    let transaction_id = rand::random::<u64>();
    let frame = ProbeFrame::ping(puncher.local, puncher.peer, transaction_id);
    if puncher
        .socket
        .send_to(address, &frame.encode(puncher.probe_key().as_ref()))
        .await
        .is_ok()
    {
        count_sent(diagnostics, address);
        sent.insert(
            transaction_id,
            SentProbe {
                sent_at: Instant::now(),
                path,
                source: ProbeSource::Magic,
            },
        );
    }
}

/// Answers the peer's probe frames and says what they proved.
///
/// Only a pong proves a path: it is the round trip itself, made of the two
/// legs QUIC is about to depend on. A ping is answered and noted as one-way
/// evidence — see [`Heard`] — and a ping arriving through a carrier is not
/// even that: the relay machinery keeps that path itself, and evidence of it
/// here would report a relayed connection as a direct one.
async fn handle_probe(
    puncher: &Puncher<'_>,
    inbound: InboundProbe,
    sent: &mut HashMap<u64, SentProbe>,
    heard: &mut Heard,
    candidates: &mut Vec<Candidate>,
    peer_reflexive_count: &mut usize,
    diagnostics: &mut PunchDiagnostics,
) -> Option<BestPath> {
    let InboundProbe { source, frame, .. } = inbound;
    if source.is_ipv4() {
        diagnostics.received_ipv4 += 1;
    } else {
        diagnostics.received_ipv6 += 1;
    }
    // The socket only routes frames addressed to this peer pair, but a stale
    // frame from a previous session could still arrive.
    if frame.source != puncher.peer || frame.destination != puncher.local {
        return None;
    }

    match frame.kind {
        FrameKind::Ping => {
            diagnostics.valid_ping += 1;
            let answered = puncher
                .socket
                .send_to(
                    source,
                    &frame
                        .pong(puncher.local)
                        .encode(puncher.probe_key().as_ref()),
                )
                .await
                .is_ok();
            if answered {
                count_sent(diagnostics, source);
            }

            // A carried path stands for a third player forwarding, and it
            // arrives as one of this layer's own synthetic addresses rather
            // than as anything a NAT produced. Its own path task already
            // keeps it; here it is only answered, never learned or counted.
            let relayed = crate::magicsock::is_relay(source);

            // What kind of path this is otherwise comes from the announcement.
            // Guessing it from the address family would file a local address
            // as a punched one, which ranks it below what it is and misreports
            // it to the player.
            let known = candidates
                .iter()
                .find(|candidate| candidate.addr == source)
                .map(|candidate| candidate.kind);
            let kind = known.unwrap_or(if source.is_ipv6() {
                CandidateKind::Ip6
            } else {
                CandidateKind::Stun
            });
            if !relayed && known.is_none() && *peer_reflexive_count < MAX_PEER_REFLEXIVE_CANDIDATES
            {
                let candidate = Candidate { kind, addr: source };
                send_probe(
                    puncher,
                    candidate.addr,
                    path_for_candidate(&candidate),
                    sent,
                    diagnostics,
                )
                .await;
                tracing::debug!(%source, "learned a peer-reflexive candidate");
                candidates.push(candidate);
                *peer_reflexive_count += 1;
                diagnostics.learned_reflexive += 1;
            }

            if answered && !relayed {
                heard.note(BestPath {
                    address: source,
                    path: path_for_candidate(&Candidate { kind, addr: source }),
                    rtt: Duration::ZERO,
                    source: ProbeSource::Magic,
                });
            }
            None
        }
        FrameKind::Pong => {
            diagnostics.valid_pong += 1;
            let probe = sent.remove(&frame.transaction_id)?;
            let proven = BestPath {
                address: source,
                path: probe.path,
                rtt: probe.sent_at.elapsed(),
                source: probe.source,
            };
            tracing::debug!(
                %source,
                path = ?proven.path,
                rtt_ms = proven.rtt.as_millis(),
                "a pong proved the path"
            );
            Some(proven)
        }
    }
}

pub(crate) fn path_for_candidate(candidate: &Candidate) -> PathKind {
    match candidate.kind {
        CandidateKind::Lan => PathKind::Lan,
        CandidateKind::Ip6 => PathKind::DirectIpv6,
        CandidateKind::Mapped => PathKind::Mapped,
        CandidateKind::Stun => PathKind::Punched,
    }
}

fn count_sent(diagnostics: &mut PunchDiagnostics, address: SocketAddr) {
    if address.is_ipv4() {
        diagnostics.sent_ipv4 += 1;
    } else {
        diagnostics.sent_ipv6 += 1;
    }
}

/// Probe frames must stay small enough that the magic socket can tell them
/// apart from QUIC packets without ambiguity.
const _: () = assert!(FRAME_LEN < RECV_BUFFER_LEN);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use crate::network::SocketSet;

    #[test]
    fn session_id_round_trips() {
        let session = SessionId([0x12, 0x34, 0xab, 0xcd, 1, 2, 3, 4]);
        assert_eq!(session.to_string().parse(), Ok(session));
        assert!("s-short".parse::<SessionId>().is_err());
    }

    fn candidate(kind: CandidateKind, port: u16) -> Candidate {
        Candidate {
            kind,
            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        }
    }

    fn best(kind: CandidateKind) -> BestPath {
        BestPath {
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
            path: path_for_candidate(&candidate(kind, 1)),
            rtt: Duration::ZERO,
            source: ProbeSource::Magic,
        }
    }

    /// One-way evidence keeps only the best class it has heard from, so the
    /// fallback claims the most it can honestly claim and nothing more.
    #[test]
    fn heard_evidence_keeps_the_best_class() {
        let mut heard = Heard::default();
        heard.note(best(CandidateKind::Stun));
        heard.note(best(CandidateKind::Lan));
        heard.note(best(CandidateKind::Stun));
        assert_eq!(
            heard.into_fallback().map(|best| best.path),
            Some(PathKind::Lan)
        );
    }

    /// The two kinds of switch would be treated oppositely, so a switch
    /// between two addresses of the same class must never be mistaken for one
    /// that changes what kind of link is underneath.
    #[test]
    fn moving_between_addresses_of_one_class_is_not_a_class_change() {
        assert!(!PathKind::Lan.crosses_classes(PathKind::Lan));
        assert!(!PathKind::Punched.crosses_classes(PathKind::Punched));
        assert!(PathKind::Lan.crosses_classes(PathKind::Punched));
        assert!(PathKind::Punched.crosses_classes(PathKind::Via));
        assert!(PathKind::DirectIpv6.crosses_classes(PathKind::Lan));
    }

    #[test]
    fn path_priority_prefers_lan_then_ipv6() {
        assert!(PathKind::Lan.priority() > PathKind::DirectIpv6.priority());
        assert!(PathKind::DirectIpv6.priority() > PathKind::Punched.priority());
    }

    /// A peer without the shorter window still runs its phases ten seconds in.
    /// Giving up on direct paths early must not mean being gone by then.
    #[test]
    fn an_early_birthday_phase_still_covers_a_peer_that_starts_late() {
        let config = PunchConfig::default();
        assert!(config.birthday_head_start > config.fast_phase);
        assert!(config.birthday_head_start < config.duration);

        let ends = config.birthday_head_start + config.birthday_duration;
        let late_peer_ends = config.duration + Duration::from_secs(8);
        assert!(ends >= late_peer_ends);

        // Enough guesses are left for that part to be worth having: fewer than
        // one in a hundred such phases may miss all of the mappings.
        let first = config.birthday_head_start + config.birthday_initial_delay;
        let overlap = (first + guess_window(&config)).saturating_sub(config.duration);
        let guesses = (config.birthday_guess_count * config.birthday_guess_rounds) as f64
            * overlap.as_secs_f64()
            / guess_window(&config).as_secs_f64();
        let hit = config.birthday_socket_count as f64 / f64::from(u16::MAX - ports::MIN_PORT);
        assert!((1.0 - hit).powf(guesses) < 0.01);
    }

    #[test]
    fn guesses_leave_spread_out_rather_than_in_bursts() {
        let config = PunchConfig::default();
        let total = config.birthday_guess_count * config.birthday_guess_rounds;
        let window = guess_window(&config);

        // The guessing has to finish inside the window it is given, or the
        // tail of it lands after the peer has closed its mappings.
        assert!(window < config.birthday_duration - config.birthday_initial_delay);

        // A whole round used to leave inside one millisecond, which reads as a
        // port scan to anything counting. Whatever these numbers become, two
        // guesses must not share an instant.
        let pace = window / total as u32;
        assert!(
            pace >= Duration::from_micros(500),
            "{pace:?} between guesses is still a burst"
        );
    }

    #[test]
    fn the_mapping_side_spreads_its_probes_too() {
        let config = PunchConfig::default();
        let rounds = rounds_in(config.birthday_duration, config.birthday_round_interval);
        let total = config.birthday_socket_count * rounds;
        let pace = config.birthday_duration / total as u32;

        // A whole round of mappings used to leave inside a millisecond. This is
        // the direction of the pair that actually delivers, so it is the one
        // that most needs not to look like a flood.
        assert!(
            pace >= Duration::from_micros(500),
            "{pace:?} between probes is still a burst"
        );
        // And the sockets are walked in order, so every mapping still exists
        // within the first round rather than trickling in over the window.
        assert!(config.birthday_socket_count as u32 * pace <= config.birthday_round_interval);
    }

    #[test]
    fn counts_the_rounds_a_window_holds() {
        assert_eq!(
            rounds_in(Duration::from_secs(8), Duration::from_millis(500)),
            16
        );
        // A window shorter than one round still gets a round.
        assert_eq!(
            rounds_in(Duration::from_millis(100), Duration::from_secs(1)),
            1
        );
        assert_eq!(rounds_in(Duration::from_secs(8), Duration::ZERO), 1);
    }

    /// The mappings this side opens are what the peer answers, and they used to
    /// leave in one burst per round. Spreading them must not cost any of them.
    #[tokio::test]
    async fn the_mapping_side_pays_its_whole_schedule() {
        let local = Identity::generate().unwrap();
        let peer = Identity::generate().unwrap();
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let _endpoint = crate::transport::host_endpoint(socket.clone(), &local).unwrap();
        let mut probes = socket.subscribe(peer.node_id());

        // Counts what arrives and never answers, so the phase runs to its end.
        let deaf = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, deaf.local_addr().unwrap().port()));
        let arrivals = Arc::new(std::sync::Mutex::new(Vec::new()));
        let counting = tokio::spawn({
            let arrivals = arrivals.clone();
            async move {
                let mut buffer = [0_u8; RECV_BUFFER_LEN];
                while let Ok((_, source)) = deaf.recv_from(&mut buffer).await {
                    arrivals.lock().unwrap().push(source);
                }
            }
        });

        const SOCKETS: usize = 16;
        let mut sockets = Vec::with_capacity(SOCKETS);
        for _ in 0..SOCKETS {
            sockets.push(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        }
        let config = PunchConfig {
            birthday_duration: Duration::from_millis(800),
            birthday_round_interval: Duration::from_millis(200),
            ..PunchConfig::default()
        };
        let mut diagnostics = PunchDiagnostics::default();
        let mut puncher = Puncher {
            socket: &socket,
            probes: &mut probes,
            local: local.node_id(),
            peer: peer.node_id(),
        };
        let outcome = birthday_edm_with_sockets(
            &mut puncher,
            sockets,
            &mut Vec::new(),
            &[target],
            &config,
            &mut Heard::default(),
            &mut diagnostics,
        )
        .await;
        assert!(
            matches!(outcome, Ok(None)),
            "nothing answered, so no path was proven"
        );
        counting.abort();

        let arrivals = arrivals.lock().unwrap();
        let distinct: HashSet<_> = arrivals.iter().map(SocketAddr::port).collect();
        assert_eq!(
            distinct.len(),
            SOCKETS,
            "every mapping has to be opened, or the peer's guesses aim at nothing"
        );
        // Four rounds of sixteen. A wake-up landing on the deadline can owe the
        // last batch, which is the schedule ending rather than a probe lost.
        let expected =
            SOCKETS * rounds_in(config.birthday_duration, config.birthday_round_interval);
        assert!(
            arrivals.len() + MAX_PACED_BATCH >= expected && arrivals.len() <= expected,
            "{} of {expected} probes arrived",
            arrivals.len(),
        );
    }

    /// Both sides guess, so both can be answered on different sockets at once.
    /// They have to come out holding the two ends of the same pair, or each
    /// sends to a socket the other has just closed.
    #[tokio::test]
    async fn two_guessing_sides_settle_on_the_same_pair() {
        const SOCKETS: usize = 8;
        let mut sides = Vec::new();
        for _ in 0..2 {
            let identity = Identity::generate().unwrap();
            let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
            let endpoint = crate::transport::host_endpoint(socket.clone(), &identity).unwrap();
            let mut sockets = Vec::new();
            for _ in 0..SOCKETS {
                sockets.push(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
            }
            let ports: Vec<_> = sockets
                .iter()
                .map(|socket| socket.local_addr().unwrap())
                .collect();
            sides.push((identity.node_id(), socket, endpoint, sockets, ports));
        }
        let (b, a) = (sides.pop().unwrap(), sides.pop().unwrap());
        // Every guess lands, on every socket: the worst case for agreeing.
        async fn settle(
            local: NodeId,
            peer: NodeId,
            socket: Arc<MagicSocket>,
            sockets: Vec<UdpSocket>,
            guesses: Vec<SocketAddr>,
        ) -> (SocketAddr, Vec<SocketAddr>) {
            let own = sockets
                .iter()
                .map(|socket| socket.local_addr().unwrap())
                .collect();
            let mut probes = socket.subscribe(peer);
            socket.attach_peer(peer);
            let mut puncher = Puncher {
                socket: &socket,
                probes: &mut probes,
                local,
                peer,
            };
            let best = birthday_mutual_with_sockets(
                &mut puncher,
                sockets,
                &mut Vec::new(),
                &guesses,
                &PunchConfig {
                    birthday_duration: Duration::from_secs(3),
                    ..PunchConfig::default()
                },
                &mut Heard::default(),
                &mut PunchDiagnostics::default(),
            )
            .await
            .unwrap()
            .expect("every guess lands");
            (best.address, own)
        }
        let guesses = |ports: &[SocketAddr]| ports.repeat(4);
        let (one, two) = tokio::join!(
            settle(a.0, b.0, a.1.clone(), a.3, guesses(&b.4)),
            settle(b.0, a.0, b.1.clone(), b.3, guesses(&a.4)),
        );
        // What each side sends to is what the other side kept: nothing but the
        // nominated pair still answers.
        assert!(two.1.contains(&one.0) && one.1.contains(&two.0));
        let bound = |address: SocketAddr| std::net::UdpSocket::bind(address).is_err();
        assert!(bound(one.0), "the socket A sends to is still open at B");
        assert!(bound(two.0), "the socket B sends to is still open at A");
        for port in a.4.iter().chain(&b.4) {
            assert_eq!(bound(*port), *port == one.0 || *port == two.0, "{port}");
        }
    }

    /// The field bug this replaced: an IPv6 path that only ever *pinged* us —
    /// its leg from here was black-holed by cross-carrier routing — outranked
    /// an IPv4 path that answered twenty probes, and the QUIC handshake then
    /// spent its whole deadline in the dead direction. One-way evidence must
    /// lose to any completed round trip, whatever the classes say.
    #[tokio::test]
    async fn a_proven_path_beats_a_better_class_that_only_pings() {
        let local = Identity::generate().unwrap();
        let peer = Identity::generate().unwrap();
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let _endpoint = crate::transport::host_endpoint(socket.clone(), &local).unwrap();
        let listening = SocketAddr::from((Ipv4Addr::LOCALHOST, local_ipv4_port(&socket)));

        // Pings and never answers, like a route that only works one way.
        let one_way = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let one_way_addr =
            SocketAddr::from((Ipv4Addr::LOCALHOST, one_way.local_addr().unwrap().port()));
        let (from, to) = (peer.node_id(), local.node_id());
        let pinging = tokio::spawn(async move {
            loop {
                let frame = ProbeFrame::ping(from, to, rand::random::<u64>());
                let _ = one_way.send_to(&frame.encode(None), listening).await;
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        });

        let (answering, answering_addr) = answering_socket(peer.node_id()).await;

        let mut probes = socket.subscribe(peer.node_id());
        let outcome = punch(
            socket.clone(),
            &mut probes,
            local.node_id(),
            peer.node_id(),
            &[
                // The one-way address is announced as the better class.
                Candidate {
                    kind: CandidateKind::Lan,
                    addr: one_way_addr,
                },
                Candidate {
                    kind: CandidateKind::Stun,
                    addr: answering_addr,
                },
            ],
            0,
            PunchConfig {
                start_delay: Duration::ZERO,
                duration: Duration::from_secs(3),
                ..PunchConfig::default()
            },
        )
        .await
        .expect("an answering path is there to be found");
        pinging.abort();
        answering.abort();

        assert_eq!(outcome.peer_addr, answering_addr);
        assert_eq!(outcome.path, PathKind::Punched);
        assert!(
            !outcome.rtt.is_zero(),
            "a proven path carries a measured round trip"
        );
    }

    /// The first completed round trip ends the punch. Choosing a better class
    /// is the resident path layer's job, underneath the connection it keeps —
    /// waiting here would keep the player staring at "connecting" over a path
    /// that already works.
    #[tokio::test]
    async fn the_first_pong_ends_the_window() {
        let local = Identity::generate().unwrap();
        let peer = Identity::generate().unwrap();
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let _endpoint = crate::transport::host_endpoint(socket.clone(), &local).unwrap();
        let (answering, answering_addr) = answering_socket(peer.node_id()).await;

        let mut probes = socket.subscribe(peer.node_id());
        let started = Instant::now();
        let outcome = punch(
            socket.clone(),
            &mut probes,
            local.node_id(),
            peer.node_id(),
            &[Candidate {
                kind: CandidateKind::Stun,
                addr: answering_addr,
            }],
            0,
            PunchConfig {
                start_delay: Duration::ZERO,
                ..PunchConfig::default()
            },
        )
        .await
        .expect("the answering path is found");
        answering.abort();

        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the punch kept waiting after its answer arrived",
        );
        assert_eq!(outcome.peer_addr, answering_addr);
    }

    /// A socket that answers every ping with a pong, standing in for a peer
    /// the probes genuinely round-trip to.
    async fn answering_socket(peer: NodeId) -> (tokio::task::JoinHandle<()>, SocketAddr) {
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, socket.local_addr().unwrap().port()));
        let answering = tokio::spawn(async move {
            let mut buffer = [0_u8; RECV_BUFFER_LEN];
            loop {
                let Ok((length, source)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                let Some((frame, _)) = ProbeFrame::decode(&buffer[..length], None) else {
                    continue;
                };
                if matches!(frame.kind, FrameKind::Ping) {
                    let _ = socket.send_to(&frame.pong(peer).encode(None), source).await;
                }
            }
        });
        (answering, address)
    }

    #[test]
    fn selects_birthday_roles_from_nat_mapping_classes() {
        assert_eq!(
            birthday_role(NatClass::Edm, NatClass::Eim),
            Some(BirthdayRole::Edm)
        );
        assert_eq!(
            birthday_role(NatClass::Eim, NatClass::Edm),
            Some(BirthdayRole::Eim)
        );
        assert_eq!(
            birthday_role(NatClass::Edm, NatClass::Edm),
            Some(BirthdayRole::Both)
        );
        assert_eq!(birthday_role(NatClass::Unknown, NatClass::Edm), None);
    }

    #[test]
    fn guessed_ports_stay_above_the_reserved_range() {
        let addresses = [Ipv4Addr::new(203, 0, 113, 8)];
        let guesses = guess_addresses(&addresses, &Allocation::Anywhere, 64, false);
        assert_eq!(guesses.len(), 64);
        assert!(
            guesses
                .iter()
                .all(|address| address.port() >= ports::MIN_PORT)
        );
    }

    /// A peer whose pings arrive but whose answers do not must still settle a
    /// path.
    ///
    /// This is a real failure, not a hypothetical: a field run had the peer
    /// print `Path ready` on the strength of the pongs this side sent back,
    /// while this side reported that hole punching had failed and gave up.
    /// Four pings had arrived and been answered. Waiting for a pong to one of
    /// our own pings threw away proof we already had.
    #[tokio::test]
    async fn a_ping_that_arrives_settles_a_path_even_if_no_answer_comes_back() {
        let local = Identity::generate().unwrap();
        let peer = Identity::generate().unwrap();
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let _endpoint = crate::transport::host_endpoint(socket.clone(), &local).unwrap();
        let listening = SocketAddr::from((Ipv4Addr::LOCALHOST, local_ipv4_port(&socket)));

        // Pings, never answers. Every probe sent to it disappears.
        let deaf = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let deaf_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, deaf.local_addr().unwrap().port()));
        let (from, to) = (peer.node_id(), local.node_id());
        let pinging = tokio::spawn(async move {
            loop {
                let frame = ProbeFrame::ping(from, to, rand::random::<u64>());
                let _ = deaf.send_to(&frame.encode(None), listening).await;
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        });

        let mut probes = socket.subscribe(peer.node_id());
        let outcome = punch(
            socket.clone(),
            &mut probes,
            local.node_id(),
            peer.node_id(),
            &[Candidate {
                kind: CandidateKind::Lan,
                addr: deaf_addr,
            }],
            0,
            PunchConfig {
                start_delay: Duration::from_millis(0),
                duration: Duration::from_secs(3),
                ..PunchConfig::default()
            },
        )
        .await
        .expect("a heard peer is still worth handing to QUIC when nothing answers");
        pinging.abort();

        assert_eq!(outcome.peer_addr, deaf_addr);
        assert_eq!(outcome.path, PathKind::Lan);
    }

    /// Two birthday phases at once double the send rate on the one link a
    /// field run has ever seen deliver. The second gives way rather than
    /// queueing behind the first, because a turn taken eight seconds late is
    /// spent probing a peer that has already stopped listening.
    #[tokio::test]
    async fn a_second_birthday_phase_gives_way_rather_than_queueing() {
        let _serial = BIRTHDAY_TESTS.lock().await;
        let held = BIRTHDAY_TURN.acquire().await.unwrap();

        let config = PunchConfig {
            start_delay: Duration::ZERO,
            duration: Duration::from_millis(200),
            birthday_queue_wait: Duration::from_millis(150),
            birthday_duration: Duration::from_millis(200),
            birthday_initial_delay: Duration::from_millis(20),
            birthday_round_interval: Duration::from_millis(50),
            birthday_guess_count: 4,
            birthday_guess_rounds: 1,
            ..PunchConfig::default()
        };

        let started = Instant::now();
        let error = punch_into_the_void(&config).await;
        assert!(matches!(error, PunchError::Busy(_)), "{error}");
        assert!(
            started.elapsed() >= config.duration + config.birthday_queue_wait,
            "gave up without waiting for its turn",
        );

        // With the turn free the same punch gets as far as the phase itself,
        // so the gate is what made the difference and not the setup.
        drop(held);
        let error = punch_into_the_void(&config).await;
        assert!(matches!(error, PunchError::Timeout(_)), "{error}");
    }

    /// The birthday turn is one permit for the whole process, so tests that
    /// reach that phase have to queue behind each other rather than reading
    /// one another's turn as a busy network.
    static BIRTHDAY_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// A network that picks a public address per destination cannot say which
    /// one a peer's packets will arrive from, but it can say which ones exist,
    /// and the probe announces every address it saw. So they all stay in — a
    /// connectivity check settles in two round trips what no measurement here
    /// could decide. Guessing ports is the part that stops working: thousands
    /// of probes at one address, every one wasted if it is the wrong one.
    #[tokio::test]
    async fn an_unstable_public_address_stops_the_guessing_not_the_probing() {
        let _serial = BIRTHDAY_TESTS.lock().await;
        let config = PunchConfig {
            start_delay: Duration::ZERO,
            duration: Duration::from_millis(150),
            birthday_duration: Duration::from_millis(150),
            birthday_initial_delay: Duration::from_millis(20),
            birthday_round_interval: Duration::from_millis(50),
            birthday_guess_count: 4,
            birthday_guess_rounds: 1,
            ..PunchConfig::default()
        };
        let unstable = NatProfile {
            ip_stable: false,
            ..profile(NatClass::Eim)
        };

        let error = punch_against(&config, &[CandidateKind::Stun], &unstable).await;
        let PunchError::Timeout(diagnostics) = error else {
            panic!("the announced address still deserved its probes: {error}");
        };
        assert!(diagnostics.sent_ipv4 > 0, "nothing was probed at all");
        assert_eq!(
            diagnostics.birthday_guesses, 0,
            "guessed ports behind an address that may not be the one in use",
        );

        // The very same setup guesses once the address holds still, so it is
        // the measurement doing this rather than anything about the candidate.
        let error = punch_against(&config, &[CandidateKind::Stun], &profile(NatClass::Eim)).await;
        let PunchError::Timeout(diagnostics) = error else {
            panic!("{error}");
        };
        assert!(
            diagnostics.birthday_guesses > 0,
            "never reached the guessing at all",
        );
    }

    /// Taking a peer's probe stream ends any punch that holds it, on the spot.
    ///
    /// Nothing about that is wrong on its own — a punch with no stream hears
    /// nothing and may as well stop. What made it a fault is that adopting a
    /// carried path used to do exactly this to a punch that was still running,
    /// so a carrier turning up cut a ten-second window to three and left a
    /// mapping phase that opened its sockets and sent nothing. The session
    /// keeps carriers waiting now; this pins down why it has to.
    #[tokio::test]
    async fn taking_the_probe_stream_ends_a_punch() {
        let local = Identity::generate().unwrap();
        let peer = Identity::generate().unwrap();
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let _endpoint = crate::transport::host_endpoint(socket.clone(), &local).unwrap();
        let mut probes = socket.subscribe(peer.node_id());
        let deaf = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let deaf_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, deaf.local_addr().unwrap().port()));

        let config = PunchConfig {
            start_delay: Duration::ZERO,
            duration: Duration::from_secs(30),
            ..PunchConfig::default()
        };
        let running = {
            let socket = socket.clone();
            let (local, peer) = (local.node_id(), peer.node_id());
            tokio::spawn(async move {
                punch(
                    socket,
                    &mut probes,
                    local,
                    peer,
                    &[Candidate {
                        kind: CandidateKind::Stun,
                        addr: deaf_addr,
                    }],
                    0,
                    config,
                )
                .await
            })
        };

        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(socket.subscribe(peer.node_id()));

        let outcome = tokio::time::timeout(Duration::from_secs(5), running)
            .await
            .expect("the punch has to notice its stream is gone, not run its window out")
            .unwrap();
        assert!(outcome.is_err(), "nothing ever answered");
    }

    /// Punches as the guessing side at addresses that never answer, one bound
    /// socket per candidate so no probe draws an ICMP rejection.
    async fn punch_against(
        config: &PunchConfig,
        kinds: &[CandidateKind],
        local_nat: &NatProfile,
    ) -> PunchError {
        let local = Identity::generate().unwrap();
        let peer = Identity::generate().unwrap();
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let _endpoint = crate::transport::host_endpoint(socket.clone(), &local).unwrap();
        let mut probes = socket.subscribe(peer.node_id());

        let mut deaf = Vec::new();
        let mut candidates = Vec::new();
        for kind in kinds {
            let listener = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            candidates.push(Candidate {
                kind: *kind,
                addr: SocketAddr::from((
                    Ipv4Addr::LOCALHOST,
                    listener.local_addr().unwrap().port(),
                )),
            });
            deaf.push(listener);
        }

        punch_with_nat(
            socket.clone(),
            &mut probes,
            local.node_id(),
            peer.node_id(),
            &candidates,
            0,
            local_nat,
            &profile(NatClass::Edm),
            config.clone(),
        )
        .await
        .expect_err("nothing answers, so no path can be found")
    }

    fn profile(class: NatClass) -> NatProfile {
        NatProfile {
            class,
            ip6: false,
            udp_blocked: false,
            ip_stable: true,
        }
    }

    /// Punches as the guessing side against an address that never answers.
    async fn punch_into_the_void(config: &PunchConfig) -> PunchError {
        let local = Identity::generate().unwrap();
        let peer = Identity::generate().unwrap();
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let _endpoint = crate::transport::host_endpoint(socket.clone(), &local).unwrap();
        let mut probes = socket.subscribe(peer.node_id());
        let deaf = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let deaf_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, deaf.local_addr().unwrap().port()));

        punch_with_nat(
            socket.clone(),
            &mut probes,
            local.node_id(),
            peer.node_id(),
            &[Candidate {
                kind: CandidateKind::Stun,
                addr: deaf_addr,
            }],
            0,
            &profile(NatClass::Eim),
            &profile(NatClass::Edm),
            config.clone(),
        )
        .await
        .expect_err("nothing answers, so no path can be found")
    }

    /// Two magic sockets on loopback must find each other through their own
    /// probe streams — the path that every real punch takes.
    #[tokio::test]
    async fn two_magic_sockets_punch_through_their_probe_streams() {
        let host_identity = Identity::generate().unwrap();
        let guest_identity = Identity::generate().unwrap();
        let host = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let guest = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let host_port = local_ipv4_port(&host);
        let guest_port = local_ipv4_port(&guest);
        // The endpoints drive the sockets' receive path; without them no probe
        // frame is ever demultiplexed. Sessions build them for the same reason.
        let _host_endpoint = crate::transport::host_endpoint(host.clone(), &host_identity).unwrap();
        let _guest_endpoint =
            crate::transport::host_endpoint(guest.clone(), &guest_identity).unwrap();

        let config = PunchConfig {
            start_delay: Duration::from_millis(0),
            duration: Duration::from_secs(3),
            ..PunchConfig::default()
        };
        let host_candidate = Candidate {
            kind: CandidateKind::Lan,
            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, host_port)),
        };
        let guest_candidate = Candidate {
            kind: CandidateKind::Lan,
            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, guest_port)),
        };

        let mut host_probes = host.subscribe(guest_identity.node_id());
        let mut guest_probes = guest.subscribe(host_identity.node_id());
        let (host_result, guest_result) = tokio::time::timeout(
            Duration::from_secs(10),
            futures_util::future::join(
                punch(
                    host.clone(),
                    &mut host_probes,
                    host_identity.node_id(),
                    guest_identity.node_id(),
                    std::slice::from_ref(&guest_candidate),
                    0,
                    config.clone(),
                ),
                punch(
                    guest.clone(),
                    &mut guest_probes,
                    guest_identity.node_id(),
                    host_identity.node_id(),
                    std::slice::from_ref(&host_candidate),
                    0,
                    config,
                ),
            ),
        )
        .await
        .expect("both sides finish their punch window");

        let host_result = host_result.expect("the host reaches the guest");
        let guest_result = guest_result.expect("the guest reaches the host");
        assert_eq!(host_result.path, PathKind::Lan);
        assert_eq!(guest_result.path, PathKind::Lan);
        assert_eq!(host_result.peer_addr.port(), guest_port);
        assert_eq!(guest_result.peer_addr.port(), host_port);
    }

    /// A punch that finds nothing must still release the peer, so the next
    /// attempt for the same peer gets its own stream.
    #[tokio::test]
    async fn a_failed_punch_reports_the_diagnostics_it_collected() {
        let identity = Identity::generate().unwrap();
        let local = identity.node_id();
        let peer = Identity::generate().unwrap().node_id();
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let _endpoint = crate::transport::host_endpoint(socket.clone(), &identity).unwrap();
        let mut probes = socket.subscribe(peer);
        let unreachable = Candidate {
            kind: CandidateKind::Lan,
            // Reserved for documentation, so nothing can answer.
            addr: SocketAddr::from(([192, 0, 2, 1], 41_641)),
        };
        let config = PunchConfig {
            start_delay: Duration::from_millis(0),
            duration: Duration::from_millis(300),
            ..PunchConfig::default()
        };

        let error = punch(
            socket.clone(),
            &mut probes,
            local,
            peer,
            &[unreachable],
            0,
            config,
        )
        .await
        .expect_err("an unreachable candidate cannot answer");
        assert!(matches!(error, PunchError::Timeout(_)));
        assert!(error.to_string().contains("hole-punch window expired"));
    }

    fn local_ipv4_port(socket: &Arc<MagicSocket>) -> u16 {
        use quinn::AsyncUdpSocket;
        // Both families share the port the set was bound to.
        socket.local_addr().unwrap().port()
    }
}
