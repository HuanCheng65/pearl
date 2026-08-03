use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::task::Poll;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep_until};

use crate::identity::NodeId;
use crate::network::SocketSet;
use crate::probe::{Candidate, CandidateKind, NatClass};

const MAGIC: [u8; 4] = *b"PRL1";
const FRAME_LEN: usize = 77;
const RECV_BUFFER_LEN: usize = 1_200;
const PING: u8 = 1;
const PONG: u8 = 2;
const MAX_PEER_REFLEXIVE_CANDIDATES: usize = 16;
const MIN_GUESSED_PORT: u16 = 1_024;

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
enum FrameKind {
    Ping,
    Pong,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProbeFrame {
    kind: FrameKind,
    source: NodeId,
    destination: NodeId,
    transaction_id: u64,
}

impl ProbeFrame {
    fn encode(self) -> [u8; FRAME_LEN] {
        let mut bytes = [0_u8; FRAME_LEN];
        bytes[0..4].copy_from_slice(&MAGIC);
        bytes[4] = match self.kind {
            FrameKind::Ping => PING,
            FrameKind::Pong => PONG,
        };
        bytes[5..37].copy_from_slice(self.source.as_bytes());
        bytes[37..69].copy_from_slice(self.destination.as_bytes());
        bytes[69..77].copy_from_slice(&self.transaction_id.to_be_bytes());
        bytes
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != FRAME_LEN || bytes[0..4] != MAGIC {
            return None;
        }
        let kind = match bytes[4] {
            PING => FrameKind::Ping,
            PONG => FrameKind::Pong,
            _ => return None,
        };
        Some(Self {
            kind,
            source: NodeId::from_public_key(&bytes[5..37]).ok()?,
            destination: NodeId::from_public_key(&bytes[37..69]).ok()?,
            transaction_id: u64::from_be_bytes(bytes[69..77].try_into().ok()?),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    Lan,
    DirectIpv6,
    Punched,
}

impl PathKind {
    fn priority(self) -> u8 {
        match self {
            Self::Lan => 4,
            Self::DirectIpv6 => 3,
            Self::Punched => 2,
        }
    }

    pub fn report_name(self) -> &'static str {
        match self {
            Self::Lan => "ip4",
            Self::DirectIpv6 => "ip6",
            Self::Punched => "punched",
        }
    }
}

/// A successful punch keeps the whole socket set rather than the single socket
/// that matched the local selection. Each side picks its own best path, so the
/// peer may well answer on the other address family; see [`crate::magicsock`].
#[derive(Debug)]
pub struct PunchOutcome {
    pub sockets: SocketSet,
    pub peer_addr: SocketAddr,
    pub path: PathKind,
    pub rtt: Duration,
}

#[derive(Debug, Clone)]
pub struct PunchConfig {
    pub start_delay: Duration,
    pub duration: Duration,
    pub fast_phase: Duration,
    pub fast_interval: Duration,
    pub slow_interval: Duration,
    pub selection_grace: Duration,
    pub birthday_socket_count: usize,
    pub birthday_guess_count: usize,
    pub birthday_guess_rounds: usize,
    pub birthday_initial_delay: Duration,
    pub birthday_round_interval: Duration,
    pub birthday_duration: Duration,
}

impl Default for PunchConfig {
    fn default() -> Self {
        Self {
            start_delay: Duration::from_millis(500),
            duration: Duration::from_secs(10),
            fast_phase: Duration::from_secs(2),
            fast_interval: Duration::from_millis(50),
            slow_interval: Duration::from_millis(200),
            selection_grace: Duration::from_millis(150),
            birthday_socket_count: 256,
            birthday_guess_count: 256,
            // The two birthday windows only overlap as well as `punch_go`
            // delivery allows, so both sides keep working for long enough to
            // absorb several seconds of WebSocket skew (DESIGN §4.2).
            birthday_guess_rounds: 12,
            birthday_initial_delay: Duration::from_millis(200),
            birthday_round_interval: Duration::from_millis(500),
            birthday_duration: Duration::from_secs(8),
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
    Io(io::Error),
}

impl fmt::Display for PunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCandidates => f.write_str("peer has no candidate for an available socket"),
            Self::Timeout(diagnostics) => {
                write!(f, "UDP hole-punch window expired; {diagnostics}")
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
}

#[derive(Debug, Clone, Copy)]
struct BirthdaySentProbe {
    sent_at: Instant,
    socket_index: usize,
}

#[derive(Debug, Clone, Copy)]
struct BirthdayBestPath {
    socket_index: usize,
    address: SocketAddr,
    rtt: Duration,
}

#[derive(Debug, Clone, Copy)]
struct BestPath {
    address: SocketAddr,
    path: PathKind,
    rtt: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BirthdayRole {
    Edm,
    Eim,
}

pub async fn punch(
    sockets: SocketSet,
    local: NodeId,
    peer: NodeId,
    candidates: &[Candidate],
    start_at_unix_ms: u64,
    config: PunchConfig,
) -> Result<PunchOutcome, PunchError> {
    punch_with_nat(
        sockets,
        local,
        peer,
        candidates,
        start_at_unix_ms,
        NatClass::Unknown,
        NatClass::Unknown,
        config,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn punch_with_nat(
    sockets: SocketSet,
    local: NodeId,
    peer: NodeId,
    candidates: &[Candidate],
    start_at_unix_ms: u64,
    local_nat: NatClass,
    peer_nat: NatClass,
    config: PunchConfig,
) -> Result<PunchOutcome, PunchError> {
    let mut candidates: Vec<_> = candidates
        .iter()
        .filter(|candidate| sockets.socket_for(candidate.addr).is_some())
        .cloned()
        .collect();
    if candidates.is_empty() {
        return Err(PunchError::NoCandidates);
    }

    let birthday_role = birthday_role(local_nat, peer_nat);
    let mut diagnostics = PunchDiagnostics {
        server_clock_delta_ms: server_clock_delta_ms(start_at_unix_ms),
        local_start_delay_ms: config.start_delay.as_millis().min(u128::from(u64::MAX)) as u64,
        ..PunchDiagnostics::default()
    };
    tracing::info!(
        %peer,
        candidates = candidates.len(),
        ?local_nat,
        ?peer_nat,
        ?birthday_role,
        "starting hole punch"
    );
    tokio::time::sleep(config.start_delay).await;
    let started = Instant::now();
    // The direct window always runs to completion. Shortening it when a
    // birthday round is queued would remove the very slack DESIGN §4.2 relies
    // on to absorb the two sides' `punch_go` delivery difference.
    let deadline = started + config.duration;
    let mut next_send = started;
    let mut selection_deadline = None;
    let mut sent = HashMap::<u64, SentProbe>::new();
    let mut best = None;
    let mut peer_reflexive_count = 0;
    let mut ipv4_buffer = [0_u8; RECV_BUFFER_LEN];

    loop {
        let wake_at = selection_deadline.unwrap_or(deadline).min(next_send);
        tokio::select! {
            _ = sleep_until(wake_at) => {
                let now = Instant::now();
                if selection_deadline.is_some_and(|selection| now >= selection) || now >= deadline {
                    break;
                }
                if now >= next_send {
                    send_probe_batch(
                        &sockets,
                        local,
                        peer,
                        &candidates,
                        &mut sent,
                        &mut diagnostics,
                    ).await;
                    let interval = if now.duration_since(started) < config.fast_phase {
                        config.fast_interval
                    } else {
                        config.slow_interval
                    };
                    next_send = now + interval;
                }
            }
            received = sockets.ipv4().recv_from(&mut ipv4_buffer) => {
                let packet = received?;
                diagnostics.received_ipv4 += 1;
                handle_packet(
                    sockets.ipv4(),
                    packet,
                    &ipv4_buffer,
                    local,
                    peer,
                    &mut sent,
                    &mut best,
                    &mut selection_deadline,
                    config.selection_grace,
                    &mut candidates,
                    &mut peer_reflexive_count,
                    &mut diagnostics,
                ).await?;
            }
            received = recv_ipv6(sockets.ipv6()) => {
                let (socket, packet, buffer) = received?;
                diagnostics.received_ipv6 += 1;
                handle_packet(
                    socket,
                    packet,
                    &buffer,
                    local,
                    peer,
                    &mut sent,
                    &mut best,
                    &mut selection_deadline,
                    config.selection_grace,
                    &mut candidates,
                    &mut peer_reflexive_count,
                    &mut diagnostics,
                ).await?;
            }
        }
    }

    if let Some(best) = best {
        return Ok(primary_outcome(sockets, best));
    }

    tracing::warn!(%peer, %diagnostics, "direct paths did not answer");
    match birthday_role {
        Some(BirthdayRole::Edm) => {
            birthday_edm(sockets, local, peer, &candidates, &config, &mut diagnostics).await
        }
        Some(BirthdayRole::Eim) => {
            birthday_eim(
                sockets,
                local,
                peer,
                &mut candidates,
                &config,
                &mut diagnostics,
            )
            .await
        }
        None => Err(PunchError::Timeout(diagnostics)),
    }
}

fn primary_outcome(sockets: SocketSet, best: BestPath) -> PunchOutcome {
    tracing::info!(
        peer_addr = %best.address,
        path = ?best.path,
        rtt_ms = best.rtt.as_millis(),
        "selected direct path"
    );
    PunchOutcome {
        sockets,
        peer_addr: best.address,
        path: best.path,
        rtt: best.rtt,
    }
}

fn birthday_role(local: NatClass, peer: NatClass) -> Option<BirthdayRole> {
    match (local, peer) {
        (NatClass::Edm, NatClass::Eim | NatClass::None) => Some(BirthdayRole::Edm),
        (NatClass::Eim | NatClass::None, NatClass::Edm) => Some(BirthdayRole::Eim),
        _ => None,
    }
}

async fn birthday_edm(
    sockets: SocketSet,
    local: NodeId,
    peer: NodeId,
    candidates: &[Candidate],
    config: &PunchConfig,
    diagnostics: &mut PunchDiagnostics,
) -> Result<PunchOutcome, PunchError> {
    let targets = stun_ipv4_targets(candidates);
    if targets.is_empty() || config.birthday_socket_count == 0 {
        return Err(PunchError::Timeout(*diagnostics));
    }

    let mut birthday_sockets = Vec::with_capacity(config.birthday_socket_count);
    for _ in 0..config.birthday_socket_count {
        match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await {
            Ok(socket) => birthday_sockets.push(socket),
            Err(error) if birthday_sockets.is_empty() => return Err(PunchError::Io(error)),
            Err(_) => break,
        }
    }
    diagnostics.birthday_sockets = birthday_sockets.len().try_into().unwrap_or(u64::MAX);
    tracing::info!(
        sockets = birthday_sockets.len(),
        targets = targets.len(),
        "opening birthday mappings as the EDM side"
    );

    // The IPv6 socket survives: the peer may still complete a v6 path while
    // this side works the IPv4 mapping problem.
    let (_, ipv6) = sockets.into_parts();
    birthday_edm_with_sockets(
        birthday_sockets,
        ipv6,
        local,
        peer,
        &targets,
        config,
        diagnostics,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn birthday_edm_with_sockets(
    mut sockets: Vec<UdpSocket>,
    ipv6: Option<UdpSocket>,
    local: NodeId,
    peer: NodeId,
    targets: &[SocketAddr],
    config: &PunchConfig,
    diagnostics: &mut PunchDiagnostics,
) -> Result<PunchOutcome, PunchError> {
    let started = Instant::now();
    let deadline = started + config.birthday_duration;
    let mut next_round = started;
    let mut sent = HashMap::<u64, BirthdaySentProbe>::new();
    let mut selection_deadline = None;
    let mut best = None;
    let mut reciprocal_sources = HashSet::new();
    let mut receive = RoundRobinReceive::default();

    loop {
        let wake_at = selection_deadline.unwrap_or(deadline).min(next_round);
        tokio::select! {
            _ = sleep_until(wake_at) => {
                let now = Instant::now();
                if selection_deadline.is_some_and(|selection| now >= selection) || now >= deadline {
                    break;
                }
                // Re-send on every round: the mappings stay warm, and the peer
                // still finds them if its guessing window started late.
                for (socket_index, socket) in sockets.iter().enumerate() {
                    for target in targets {
                        send_birthday_probe(
                            socket,
                            socket_index,
                            local,
                            peer,
                            *target,
                            &mut sent,
                            diagnostics,
                        )
                        .await;
                    }
                }
                next_round = now + config.birthday_round_interval;
            }
            received = receive.next(&sockets) => {
                let (socket_index, length, source) = received?;
                diagnostics.received_ipv4 += 1;
                let Some(frame) = ProbeFrame::decode(&receive.buffer[..length]) else {
                    continue;
                };
                if frame.source != peer || frame.destination != local {
                    continue;
                }

                match frame.kind {
                    FrameKind::Ping => {
                        diagnostics.valid_ping += 1;
                        let pong = ProbeFrame {
                            kind: FrameKind::Pong,
                            source: local,
                            destination: peer,
                            ..frame
                        };
                        sockets[socket_index].send_to(&pong.encode(), source).await?;
                        count_sent(diagnostics, source);

                        if reciprocal_sources.insert((socket_index, source)) {
                            send_birthday_probe(
                                &sockets[socket_index],
                                socket_index,
                                local,
                                peer,
                                source,
                                &mut sent,
                                diagnostics,
                            ).await;
                            diagnostics.learned_reflexive += 1;
                        }
                    }
                    FrameKind::Pong => {
                        diagnostics.valid_pong += 1;
                        let Some(probe) = sent.remove(&frame.transaction_id) else {
                            continue;
                        };
                        best.get_or_insert(BirthdayBestPath {
                            socket_index: probe.socket_index,
                            address: source,
                            rtt: probe.sent_at.elapsed(),
                        });
                        selection_deadline
                            .get_or_insert_with(|| Instant::now() + config.selection_grace);
                    }
                }
            }
        }
    }

    let Some(best) = best else {
        return Err(PunchError::Timeout(*diagnostics));
    };
    tracing::info!(
        peer_addr = %best.address,
        rtt_ms = best.rtt.as_millis(),
        "selected a birthday mapping as the EDM side"
    );
    let socket = sockets.swap_remove(best.socket_index);
    Ok(PunchOutcome {
        sockets: SocketSet::from_parts(socket, ipv6),
        peer_addr: best.address,
        path: PathKind::Punched,
        rtt: best.rtt,
    })
}

async fn send_birthday_probe(
    socket: &UdpSocket,
    socket_index: usize,
    local: NodeId,
    peer: NodeId,
    address: SocketAddr,
    sent: &mut HashMap<u64, BirthdaySentProbe>,
    diagnostics: &mut PunchDiagnostics,
) {
    let transaction_id = rand::random::<u64>();
    let frame = ProbeFrame {
        kind: FrameKind::Ping,
        source: local,
        destination: peer,
        transaction_id,
    };
    if socket.send_to(&frame.encode(), address).await.is_ok() {
        count_sent(diagnostics, address);
        sent.insert(
            transaction_id,
            BirthdaySentProbe {
                sent_at: Instant::now(),
                socket_index,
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
            for offset in 0..sockets.len() {
                let index = (start + offset) % sockets.len();
                let mut read = ReadBuf::new(&mut buffer[..]);
                match sockets[index].poll_recv_from(cx, &mut read) {
                    Poll::Ready(Ok(source)) => {
                        return Poll::Ready(Ok((index, read.filled().len(), source)));
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => {}
                }
            }
            Poll::Pending
        })
        .await?;
        self.next = received.0.wrapping_add(1);
        Ok(received)
    }
}

async fn birthday_eim(
    sockets: SocketSet,
    local: NodeId,
    peer: NodeId,
    candidates: &mut Vec<Candidate>,
    config: &PunchConfig,
    diagnostics: &mut PunchDiagnostics,
) -> Result<PunchOutcome, PunchError> {
    let peer_ips = stun_ipv4_addresses(candidates);
    if peer_ips.is_empty() || config.birthday_guess_count == 0 || config.birthday_guess_rounds == 0
    {
        return Err(PunchError::Timeout(*diagnostics));
    }

    let guess_rounds: Vec<_> = (0..config.birthday_guess_rounds)
        .map(|_| random_guess_addresses(&peer_ips, config.birthday_guess_count))
        .collect();
    tracing::info!(
        rounds = guess_rounds.len(),
        per_round = guess_rounds.first().map_or(0, Vec::len),
        "guessing peer mappings as the EIM side"
    );
    birthday_eim_with_rounds(
        sockets,
        local,
        peer,
        candidates,
        guess_rounds,
        config,
        diagnostics,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn birthday_eim_with_rounds(
    sockets: SocketSet,
    local: NodeId,
    peer: NodeId,
    candidates: &mut Vec<Candidate>,
    guess_rounds: Vec<Vec<SocketAddr>>,
    config: &PunchConfig,
    diagnostics: &mut PunchDiagnostics,
) -> Result<PunchOutcome, PunchError> {
    let started = Instant::now();
    let deadline = started + config.birthday_duration;
    let mut next_round = started + config.birthday_initial_delay;
    let mut rounds_sent = 0;
    let mut sent = HashMap::<u64, SentProbe>::new();
    let mut best = None;
    let mut selection_deadline = None;
    let mut peer_reflexive_count = 0;
    let mut buffer = [0_u8; RECV_BUFFER_LEN];

    loop {
        let round_deadline = if rounds_sent < guess_rounds.len() {
            next_round
        } else {
            deadline
        };
        let wake_at = selection_deadline
            .unwrap_or(deadline)
            .min(round_deadline)
            .min(deadline);
        tokio::select! {
            _ = sleep_until(wake_at) => {
                let now = Instant::now();
                if selection_deadline.is_some_and(|selection| now >= selection)
                    || now >= deadline
                {
                    break;
                }
                if rounds_sent < guess_rounds.len() && now >= next_round {
                    for &address in &guess_rounds[rounds_sent] {
                        send_probe_on(
                            sockets.ipv4(),
                            local,
                            peer,
                            address,
                            PathKind::Punched,
                            &mut sent,
                            diagnostics,
                        ).await;
                        diagnostics.birthday_guesses += 1;
                    }
                    rounds_sent += 1;
                    next_round = now + config.birthday_round_interval;
                }
            }
            received = sockets.ipv4().recv_from(&mut buffer) => {
                let packet = received?;
                diagnostics.received_ipv4 += 1;
                handle_packet(
                    sockets.ipv4(),
                    packet,
                    &buffer,
                    local,
                    peer,
                    &mut sent,
                    &mut best,
                    &mut selection_deadline,
                    config.selection_grace,
                    candidates,
                    &mut peer_reflexive_count,
                    diagnostics,
                ).await?;
            }
        }
    }

    match best {
        Some(best) => Ok(primary_outcome(sockets, best)),
        None => Err(PunchError::Timeout(*diagnostics)),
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

fn random_guess_addresses(addresses: &[Ipv4Addr], count: usize) -> Vec<SocketAddr> {
    let port_span = u16::MAX - MIN_GUESSED_PORT + 1;
    let mut guesses = Vec::with_capacity(addresses.len().saturating_mul(count));
    for address in addresses {
        let mut ports = HashSet::with_capacity(count);
        while ports.len() < count.min(usize::from(port_span)) {
            let port = MIN_GUESSED_PORT + rand::random::<u16>() % port_span;
            ports.insert(port);
        }
        guesses.extend(
            ports
                .into_iter()
                .map(|port| SocketAddr::from((*address, port))),
        );
    }
    guesses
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

async fn send_probe_batch(
    sockets: &SocketSet,
    local: NodeId,
    peer: NodeId,
    candidates: &[Candidate],
    sent: &mut HashMap<u64, SentProbe>,
    diagnostics: &mut PunchDiagnostics,
) {
    for candidate in candidates {
        send_probe(sockets, local, peer, candidate, sent, diagnostics).await;
    }
}

async fn send_probe(
    sockets: &SocketSet,
    local: NodeId,
    peer: NodeId,
    candidate: &Candidate,
    sent: &mut HashMap<u64, SentProbe>,
    diagnostics: &mut PunchDiagnostics,
) {
    let Some(socket) = sockets.socket_for(candidate.addr) else {
        return;
    };
    send_probe_on(
        socket,
        local,
        peer,
        candidate.addr,
        path_for_candidate(candidate),
        sent,
        diagnostics,
    )
    .await;
}

async fn send_probe_on(
    socket: &UdpSocket,
    local: NodeId,
    peer: NodeId,
    address: SocketAddr,
    path: PathKind,
    sent: &mut HashMap<u64, SentProbe>,
    diagnostics: &mut PunchDiagnostics,
) {
    let transaction_id = rand::random::<u64>();
    let frame = ProbeFrame {
        kind: FrameKind::Ping,
        source: local,
        destination: peer,
        transaction_id,
    };
    if socket.send_to(&frame.encode(), address).await.is_ok() {
        count_sent(diagnostics, address);
        sent.insert(
            transaction_id,
            SentProbe {
                sent_at: Instant::now(),
                path,
            },
        );
    }
}

async fn recv_ipv6(
    socket: Option<&UdpSocket>,
) -> io::Result<(&UdpSocket, (usize, SocketAddr), [u8; RECV_BUFFER_LEN])> {
    match socket {
        Some(socket) => {
            let mut buffer = [0_u8; RECV_BUFFER_LEN];
            let packet = socket.recv_from(&mut buffer).await?;
            Ok((socket, packet, buffer))
        }
        None => std::future::pending().await,
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_packet(
    socket: &UdpSocket,
    (length, source): (usize, SocketAddr),
    buffer: &[u8],
    local: NodeId,
    peer: NodeId,
    sent: &mut HashMap<u64, SentProbe>,
    best: &mut Option<BestPath>,
    selection_deadline: &mut Option<Instant>,
    selection_grace: Duration,
    candidates: &mut Vec<Candidate>,
    peer_reflexive_count: &mut usize,
    diagnostics: &mut PunchDiagnostics,
) -> Result<(), PunchError> {
    let Some(frame) = ProbeFrame::decode(&buffer[..length]) else {
        return Ok(());
    };
    if frame.source != peer || frame.destination != local {
        return Ok(());
    }

    match frame.kind {
        FrameKind::Ping => {
            diagnostics.valid_ping += 1;
            let pong = ProbeFrame {
                kind: FrameKind::Pong,
                source: local,
                destination: peer,
                ..frame
            };
            socket.send_to(&pong.encode(), source).await?;
            count_sent(diagnostics, source);

            if !candidates.iter().any(|candidate| candidate.addr == source)
                && *peer_reflexive_count < MAX_PEER_REFLEXIVE_CANDIDATES
            {
                let candidate = Candidate {
                    kind: if source.is_ipv6() {
                        CandidateKind::Ip6
                    } else {
                        CandidateKind::Stun
                    },
                    addr: source,
                };
                send_probe_on(
                    socket,
                    local,
                    peer,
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
        }
        FrameKind::Pong => {
            diagnostics.valid_pong += 1;
            let Some(probe) = sent.remove(&frame.transaction_id) else {
                return Ok(());
            };
            let candidate = BestPath {
                address: source,
                path: probe.path,
                rtt: probe.sent_at.elapsed(),
            };
            tracing::debug!(
                %source,
                path = ?candidate.path,
                rtt_ms = candidate.rtt.as_millis(),
                "candidate path answered"
            );
            if best.is_none_or(|current| candidate.path.priority() > current.path.priority()) {
                *best = Some(candidate);
            }
            selection_deadline.get_or_insert_with(|| Instant::now() + selection_grace);
        }
    }
    Ok(())
}

fn path_for_candidate(candidate: &Candidate) -> PathKind {
    match candidate.kind {
        CandidateKind::Lan => PathKind::Lan,
        CandidateKind::Ip6 => PathKind::DirectIpv6,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    #[test]
    fn probe_frame_round_trips() {
        let source = Identity::generate().unwrap().node_id();
        let destination = Identity::generate().unwrap().node_id();
        let frame = ProbeFrame {
            kind: FrameKind::Ping,
            source,
            destination,
            transaction_id: 42,
        };
        assert_eq!(ProbeFrame::decode(&frame.encode()), Some(frame));
    }

    #[test]
    fn session_id_round_trips() {
        let session = SessionId([0x12, 0x34, 0xab, 0xcd, 1, 2, 3, 4]);
        assert_eq!(session.to_string().parse(), Ok(session));
        assert!("s-short".parse::<SessionId>().is_err());
    }

    #[test]
    fn path_priority_prefers_lan_then_ipv6() {
        assert!(PathKind::Lan.priority() > PathKind::DirectIpv6.priority());
        assert!(PathKind::DirectIpv6.priority() > PathKind::Punched.priority());
    }

    #[test]
    fn the_direct_window_is_not_shortened_by_a_queued_birthday_round() {
        let config = PunchConfig::default();
        assert_eq!(config.duration, Duration::from_secs(10));
        assert!(config.duration > config.fast_phase);
        // The EIM side must keep guessing for long enough to overlap an EDM
        // peer whose own window opened seconds earlier or later.
        assert!(
            config.birthday_initial_delay
                + config.birthday_round_interval * config.birthday_guess_rounds as u32
                >= config.birthday_duration / 2
        );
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
        assert_eq!(birthday_role(NatClass::Edm, NatClass::Edm), None);
        assert_eq!(birthday_role(NatClass::Eim, NatClass::Eim), None);
    }

    #[test]
    fn generates_unique_high_port_guesses_for_each_address() {
        let addresses = [Ipv4Addr::LOCALHOST, Ipv4Addr::new(192, 0, 2, 1)];
        let guesses = random_guess_addresses(&addresses, 256);
        assert_eq!(guesses.len(), 512);
        assert!(
            guesses
                .iter()
                .all(|address| address.port() >= MIN_GUESSED_PORT)
        );
        assert_eq!(guesses.iter().collect::<HashSet<_>>().len(), 512);
    }

    #[tokio::test]
    async fn eim_birthday_round_selects_a_guessed_endpoint() {
        let sockets = SocketSet::bind(0).await.unwrap();
        let peer_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer_addr = peer_socket.local_addr().unwrap();
        let local_id = Identity::generate().unwrap().node_id();
        let peer_id = Identity::generate().unwrap().node_id();
        let responder = tokio::spawn(async move {
            let mut buffer = [0_u8; RECV_BUFFER_LEN];
            let (length, source) = peer_socket.recv_from(&mut buffer).await.unwrap();
            let ping = ProbeFrame::decode(&buffer[..length]).unwrap();
            assert_eq!(ping.kind, FrameKind::Ping);
            let pong = ProbeFrame {
                kind: FrameKind::Pong,
                source: peer_id,
                destination: local_id,
                ..ping
            };
            peer_socket.send_to(&pong.encode(), source).await.unwrap();
        });
        let mut candidates = vec![Candidate {
            kind: CandidateKind::Stun,
            addr: peer_addr,
        }];
        let config = PunchConfig {
            selection_grace: Duration::from_millis(20),
            birthday_initial_delay: Duration::from_millis(5),
            birthday_round_interval: Duration::from_millis(20),
            birthday_duration: Duration::from_millis(300),
            ..PunchConfig::default()
        };
        let mut diagnostics = PunchDiagnostics::default();

        let outcome = birthday_eim_with_rounds(
            sockets,
            local_id,
            peer_id,
            &mut candidates,
            vec![vec![peer_addr]],
            &config,
            &mut diagnostics,
        )
        .await
        .unwrap();
        responder.await.unwrap();

        assert_eq!(outcome.peer_addr, peer_addr);
        assert_eq!(outcome.path, PathKind::Punched);
        assert_eq!(diagnostics.birthday_guesses, 1);
        assert_eq!(diagnostics.valid_pong, 1);
    }

    #[tokio::test]
    async fn edm_birthday_socket_completes_reciprocal_validation() {
        let birthday_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let birthday_addr = birthday_socket.local_addr().unwrap();
        let decoy = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer_addr = peer_socket.local_addr().unwrap();
        let local_id = Identity::generate().unwrap().node_id();
        let peer_id = Identity::generate().unwrap().node_id();
        let responder = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let ping = ProbeFrame {
                kind: FrameKind::Ping,
                source: peer_id,
                destination: local_id,
                transaction_id: 42,
            };
            peer_socket
                .send_to(&ping.encode(), birthday_addr)
                .await
                .unwrap();

            let mut buffer = [0_u8; RECV_BUFFER_LEN];
            for _ in 0..2 {
                let (length, source) = peer_socket.recv_from(&mut buffer).await.unwrap();
                let frame = ProbeFrame::decode(&buffer[..length]).unwrap();
                if frame.kind == FrameKind::Ping {
                    let pong = ProbeFrame {
                        kind: FrameKind::Pong,
                        source: peer_id,
                        destination: local_id,
                        ..frame
                    };
                    peer_socket.send_to(&pong.encode(), source).await.unwrap();
                }
            }
        });
        let config = PunchConfig {
            selection_grace: Duration::from_millis(20),
            birthday_duration: Duration::from_millis(300),
            ..PunchConfig::default()
        };
        let mut diagnostics = PunchDiagnostics::default();

        let outcome = birthday_edm_with_sockets(
            vec![birthday_socket],
            None,
            local_id,
            peer_id,
            &[decoy.local_addr().unwrap()],
            &config,
            &mut diagnostics,
        )
        .await
        .unwrap();
        responder.await.unwrap();

        assert_eq!(outcome.sockets.ipv4().local_addr().unwrap(), birthday_addr);
        assert_eq!(outcome.peer_addr, peer_addr);
        assert_eq!(outcome.path, PathKind::Punched);
        assert_eq!(diagnostics.learned_reflexive, 1);
        assert_eq!(diagnostics.valid_pong, 1);
    }

    #[tokio::test]
    async fn punches_between_two_local_sockets() {
        let left = SocketSet::bind(0).await.unwrap();
        let right = SocketSet::bind(0).await.unwrap();
        let left_addr = SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            left.ipv4().local_addr().unwrap().port(),
        ));
        let right_addr = SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            right.ipv4().local_addr().unwrap().port(),
        ));
        let left_id = Identity::generate().unwrap().node_id();
        let right_id = Identity::generate().unwrap().node_id();
        let config = PunchConfig {
            start_delay: Duration::from_millis(10),
            duration: Duration::from_secs(1),
            fast_phase: Duration::from_millis(300),
            fast_interval: Duration::from_millis(20),
            slow_interval: Duration::from_millis(50),
            selection_grace: Duration::from_millis(40),
            ..PunchConfig::default()
        };
        let start_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 30;

        let left_candidates = [Candidate {
            kind: CandidateKind::Lan,
            addr: right_addr,
        }];
        let right_candidates = [Candidate {
            kind: CandidateKind::Lan,
            addr: left_addr,
        }];
        let (left_result, right_result) = tokio::join!(
            punch(
                left,
                left_id,
                right_id,
                &left_candidates,
                start_at,
                config.clone(),
            ),
            punch(
                right,
                right_id,
                left_id,
                &right_candidates,
                start_at,
                config,
            ),
        );

        let left_result = left_result.unwrap();
        let right_result = right_result.unwrap();
        assert_eq!(left_result.path, PathKind::Lan);
        assert_eq!(right_result.path, PathKind::Lan);
        assert_eq!(left_result.peer_addr, right_addr);
        assert_eq!(right_result.peer_addr, left_addr);
    }

    #[tokio::test]
    async fn learns_peer_reflexive_address_from_an_incoming_probe() {
        let left = SocketSet::bind(0).await.unwrap();
        let right = SocketSet::bind(0).await.unwrap();
        let decoy = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let left_addr = SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            left.ipv4().local_addr().unwrap().port(),
        ));
        let right_addr = SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            right.ipv4().local_addr().unwrap().port(),
        ));
        let left_id = Identity::generate().unwrap().node_id();
        let right_id = Identity::generate().unwrap().node_id();
        let config = PunchConfig {
            start_delay: Duration::from_millis(10),
            duration: Duration::from_secs(1),
            fast_phase: Duration::from_millis(300),
            fast_interval: Duration::from_millis(20),
            slow_interval: Duration::from_millis(50),
            selection_grace: Duration::from_millis(40),
            ..PunchConfig::default()
        };
        let start_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 30;

        let left_candidates = [Candidate {
            kind: CandidateKind::Lan,
            addr: right_addr,
        }];
        let right_candidates = [Candidate {
            kind: CandidateKind::Stun,
            addr: decoy.local_addr().unwrap(),
        }];
        let (left_result, right_result) = tokio::join!(
            punch(
                left,
                left_id,
                right_id,
                &left_candidates,
                start_at,
                config.clone(),
            ),
            punch(
                right,
                right_id,
                left_id,
                &right_candidates,
                start_at,
                config,
            ),
        );

        let left_result = left_result.unwrap();
        let right_result = right_result.unwrap();
        assert_eq!(left_result.peer_addr, right_addr);
        assert_eq!(right_result.peer_addr, left_addr);
        assert_eq!(right_result.path, PathKind::Punched);
    }

    #[tokio::test]
    async fn uses_local_monotonic_delay_for_punch_start() {
        let left = SocketSet::bind(0).await.unwrap();
        let right = SocketSet::bind(0).await.unwrap();
        let left_addr = SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            left.ipv4().local_addr().unwrap().port(),
        ));
        let right_addr = SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            right.ipv4().local_addr().unwrap().port(),
        ));
        let left_id = Identity::generate().unwrap().node_id();
        let right_id = Identity::generate().unwrap().node_id();
        let config = PunchConfig {
            start_delay: Duration::from_millis(10),
            duration: Duration::from_millis(500),
            fast_phase: Duration::from_millis(200),
            fast_interval: Duration::from_millis(20),
            slow_interval: Duration::from_millis(50),
            selection_grace: Duration::from_millis(40),
            ..PunchConfig::default()
        };
        let left_candidates = [Candidate {
            kind: CandidateKind::Lan,
            addr: right_addr,
        }];
        let right_candidates = [Candidate {
            kind: CandidateKind::Lan,
            addr: left_addr,
        }];

        let result = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(
                punch(
                    left,
                    left_id,
                    right_id,
                    &left_candidates,
                    u64::MAX,
                    config.clone(),
                ),
                punch(right, right_id, left_id, &right_candidates, 0, config,),
            )
        })
        .await
        .expect("local monotonic delay must control the punch start");

        assert!(result.0.is_ok());
        assert!(result.1.is_ok());
    }
}
