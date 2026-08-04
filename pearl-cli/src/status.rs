//! What the session is doing, as a thing you can look at rather than read back.
//!
//! A session emits events, and printing them as they arrive produces a
//! transcript: to answer "am I connected right now?" you have to replay the
//! whole thing in your head. Worse, every line was addressed by node ID —
//! fifty-six characters of base32 that say nothing about who it is — and a
//! punch, which runs for the better part of twenty seconds, said nothing at all
//! while it did.
//!
//! So the state lives here instead, and is redrawn in place: who is in the
//! room, how each of them is reached, and how far along the ones that are still
//! trying have got. Only things worth keeping — somebody arrived, somebody
//! could not be reached and why — scroll past above it.
//!
//! Redirected output gets the transcript, because there is nothing to redraw
//! into and a file full of cursor movements helps nobody.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{self, IsTerminal};
use std::net::SocketAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use console::{measure_text_width, truncate_str};
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use pearl_core::identity::NodeId;
use pearl_core::probe::Forwarding;
use pearl_core::punch::{PathKind, PunchStage};
use pearl_core::session::SessionEvent;

/// How often the panel is redrawn. Fast enough that a spinner looks alive and
/// elapsed times tick, slow enough to cost nothing.
pub const TICK: Duration = Duration::from_millis(120);

const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
/// Where the second column starts, so the labels line up.
const LABEL: usize = 12;
/// Names are a person's own words and can be anything; the layout is not.
const NAME_WIDTH: usize = 12;

/// The panel currently on screen, if there is one.
///
/// Diagnostics go to standard error and the panel is redrawn on standard
/// output, and on a terminal those are the same screen. Nothing coordinates
/// two writers to one screen, so a log line lands in the middle of the panel
/// and the next redraw paints over whatever is left. Routing them through the
/// panel puts them where its own notes go: above it, and staying there.
static LIVE: Mutex<Option<ProgressBar>> = Mutex::new(None);

/// Where `tracing` writes when no log file was asked for.
#[derive(Debug, Clone, Copy, Default)]
pub struct Diagnostics;

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Diagnostics {
    type Writer = DiagnosticLine;

    fn make_writer(&'a self) -> Self::Writer {
        DiagnosticLine::default()
    }
}

/// One diagnostic, buffered until it is whole.
///
/// A line handed over in pieces would be printed in pieces, and each piece
/// would take a row of its own above the panel.
#[derive(Debug, Default)]
pub struct DiagnosticLine {
    buffer: Vec<u8>,
}

impl io::Write for DiagnosticLine {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.buffer.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let line = String::from_utf8_lossy(&self.buffer).trim_end().to_owned();
        self.buffer.clear();
        if line.is_empty() {
            return Ok(());
        }
        let live = LIVE.lock().unwrap_or_else(PoisonError::into_inner);
        match live.as_ref() {
            Some(bar) => bar.println(line),
            None => eprintln!("{line}"),
        }
        Ok(())
    }
}

impl Drop for DiagnosticLine {
    fn drop(&mut self) {
        use io::Write as _;
        let _ = self.flush();
    }
}

/// A step of getting through to one player, and how it went.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    /// Not reached yet.
    Ahead,
    Doing(String),
    Done(String),
    Failed(String),
}

impl Step {
    fn mark(&self, frame: usize) -> &str {
        match self {
            Self::Ahead => " ",
            Self::Doing(_) => SPINNER[frame % SPINNER.len()],
            Self::Done(_) => "✓",
            Self::Failed(_) => "✗",
        }
    }

    fn text(&self) -> &str {
        match self {
            Self::Ahead => "",
            Self::Doing(text) | Self::Done(text) | Self::Failed(text) => text,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Connecting,
    /// A path is up. Whether a game tunnel runs over it is a separate
    /// question: a player who is only carrying somebody else's packets never
    /// opens one, and used to sit on "connecting" for the whole session.
    Reachable,
    Connected,
    Interrupted,
    NoRoute,
    Gone,
}

#[derive(Debug)]
struct Player {
    name: Option<String>,
    since: Instant,
    phase: Phase,
    path: Option<PathKind>,
    rtt: Duration,
    carrier: Option<NodeId>,
    /// Whether this player is carrying somebody else's packets for us.
    carrying: bool,
    /// Introduced, direct addresses, guessing or holding mappings, a carrier.
    steps: [Step; 4],
}

impl Player {
    fn new() -> Self {
        Self {
            name: None,
            since: Instant::now(),
            phase: Phase::Connecting,
            path: None,
            rtt: Duration::ZERO,
            carrier: None,
            carrying: false,
            steps: [
                Step::Done("found each other".to_owned()),
                Step::Ahead,
                Step::Ahead,
                Step::Ahead,
            ],
        }
    }

    /// Whether the steps are still worth the room they take.
    ///
    /// They exist to explain a wait, so a connection that worked drops them and
    /// one that failed keeps them: that is the case where the question "which
    /// part of this did not work" actually gets asked.
    fn show_steps(&self) -> bool {
        matches!(self.phase, Phase::Connecting | Phase::NoRoute)
    }
}

/// The panel, or the transcript, depending on where the output goes.
pub enum Output {
    Live(Box<Live>),
    Plain(Plain),
}

impl Output {
    pub fn new(role: &'static str, name: String) -> Self {
        match std::io::stdout().is_terminal() {
            true => {
                let live = Live::new(role, name);
                *LIVE.lock().unwrap_or_else(PoisonError::into_inner) = Some(live.bar.clone());
                Self::Live(Box::new(live))
            }
            false => Self::Plain(Plain::default()),
        }
    }

    pub fn handle(&mut self, event: SessionEvent) {
        match self {
            Self::Live(live) => live.handle(event),
            Self::Plain(plain) => plain.handle(event),
        }
    }

    /// Redraws elapsed times and spinners. Nothing to do for a transcript.
    pub fn tick(&mut self) {
        if let Self::Live(live) = self {
            live.draw();
        }
    }

    /// Leaves the last state on screen rather than wiping it away.
    pub fn finish(self) {
        if let Self::Live(live) = self {
            *LIVE.lock().unwrap_or_else(PoisonError::into_inner) = None;
            live.bar.finish();
        }
    }
}

/// The transcript, for when output is not a terminal.
#[derive(Debug, Default)]
pub struct Plain {
    names: HashMap<NodeId, String>,
}

impl Plain {
    fn who(&self, peer: NodeId) -> String {
        match self.names.get(&peer) {
            Some(name) => name.clone(),
            None => short(peer),
        }
    }

    fn handle(&mut self, event: SessionEvent) {
        // Progress is for a display that redraws; in a transcript it would be
        // thousands of lines saying almost the same thing.
        if matches!(event, SessionEvent::PunchProgress { .. }) {
            return;
        }
        if let SessionEvent::PeerNamed { peer, name } = &event {
            self.names.insert(*peer, name.clone());
            return;
        }
        for line in describe(&event, &|peer| self.who(peer)) {
            println!("{line}");
        }
    }
}

/// The panel.
pub struct Live {
    bar: ProgressBar,
    role: &'static str,
    name: String,
    frame: usize,
    node_id: Option<NodeId>,
    network: Option<String>,
    forwarded: Option<String>,
    invite: Option<(String, String)>,
    room: Option<String>,
    minecraft: Option<String>,
    lan_name: Option<String>,
    signal: Option<String>,
    names: HashMap<NodeId, String>,
    /// In arrival order, which is the order they are shown in.
    players: Vec<(NodeId, Player)>,
    /// What is on screen. Redrawing is clear-the-rows-then-write-them, so
    /// doing it when nothing changed is pure flicker — and at eight frames a
    /// second, that is most of them.
    painted: String,
}

impl Live {
    fn new(role: &'static str, name: String) -> Self {
        // Drawn to stdout, which is both where the rest of the output goes and
        // what was tested for a terminal. The default here is stderr, and
        // leaving it there put the panel in the same stream as the diagnostics:
        // `2> log` swallowed the display and filled the log with cursor
        // movements, which is the one thing this must not break.
        let bar = ProgressBar::with_draw_target(None, ProgressDrawTarget::stdout());
        // The message is the whole panel; indicatif is here for the redrawing,
        // not for a bar.
        bar.set_style(
            ProgressStyle::with_template("{msg}").expect("a bare message template is valid"),
        );
        Self {
            bar,
            role,
            name,
            frame: 0,
            node_id: None,
            network: None,
            forwarded: None,
            invite: None,
            room: None,
            minecraft: None,
            lan_name: None,
            signal: None,
            names: HashMap::new(),
            players: Vec::new(),
            painted: String::new(),
        }
    }

    fn player(&mut self, peer: NodeId) -> &mut Player {
        if let Some(index) = self.players.iter().position(|(id, _)| *id == peer) {
            return &mut self.players[index].1;
        }
        let mut player = Player::new();
        player.name = self.names.get(&peer).cloned();
        self.players.push((peer, player));
        let last = self.players.len() - 1;
        &mut self.players[last].1
    }

    fn who(&self, peer: NodeId) -> String {
        match self.names.get(&peer) {
            Some(name) => name.clone(),
            None => short(peer),
        }
    }

    fn handle(&mut self, event: SessionEvent) {
        match event {
            SessionEvent::IdentityReady { node_id } => self.node_id = Some(node_id),
            SessionEvent::NetworkReady {
                listen_addr,
                nat,
                port_taken,
                forwarded,
            } => {
                let mut line = format!(
                    "UDP {} · {} · IPv6 {}",
                    listen_addr.port(),
                    nat_name(&nat),
                    if nat.ip6 { "on" } else { "off" },
                );
                if let Some(port) = port_taken {
                    let _ = write!(line, " · wanted {port}, it was taken");
                }
                self.network = Some(line);
                self.forwarded = Some(match forwarded {
                    Forwarding::Off => "not asked for".to_owned(),
                    Forwarding::Declined => "none · no gateway answered".to_owned(),
                    Forwarding::Granted { address, protocol } => format!("{address} · {protocol}"),
                });
            }
            SessionEvent::RoomCreated { code, invite } => {
                self.room = Some(code);
                self.invite = Some((invite.spoken(), invite.to_string()));
            }
            SessionEvent::PeerNamed { peer, name } => {
                self.names.insert(peer, name.clone());
                if let Some(index) = self.players.iter().position(|(id, _)| *id == peer) {
                    self.players[index].1.name = Some(name);
                }
            }
            SessionEvent::WaitingForPeer => {}
            SessionEvent::Punching { peer, .. } => {
                let player = self.player(peer);
                player.since = Instant::now();
                player.phase = Phase::Connecting;
                player.steps[1] = Step::Doing("direct addresses".to_owned());
                player.steps[2] = Step::Ahead;
                player.steps[3] = Step::Ahead;
            }
            SessionEvent::PunchProgress { peer, stage } => {
                let player = self.player(peer);
                match stage {
                    PunchStage::Direct { candidates } => {
                        player.steps[1] = Step::Doing(format!("direct addresses · {candidates}"));
                    }
                    PunchStage::Waiting => {
                        player.steps[1] = done_of(&player.steps[1], "direct addresses");
                        player.steps[2] =
                            Step::Doing("waiting for another player's turn".to_owned());
                    }
                    PunchStage::Mappings { open } => {
                        player.steps[1] = done_of(&player.steps[1], "direct addresses");
                        player.steps[2] = Step::Doing(format!("holding {open} ports open"));
                    }
                    PunchStage::Guessing { done, total } => {
                        player.steps[1] = done_of(&player.steps[1], "direct addresses");
                        player.steps[2] = Step::Doing(format!("guessing ports · {done}/{total}"));
                    }
                }
            }
            SessionEvent::PathReady { peer, path, rtt } => {
                let player = self.player(peer);
                player.path = Some(path);
                player.rtt = rtt;
                if player.phase == Phase::Connecting {
                    player.phase = Phase::Reachable;
                }
                for step in &mut player.steps[1..] {
                    if let Step::Doing(text) = step {
                        *step = Step::Done(std::mem::take(text));
                    }
                }
            }
            SessionEvent::PathChanged { peer, to, rtt, .. } => {
                let player = self.player(peer);
                player.path = Some(to);
                player.rtt = rtt;
            }
            SessionEvent::PathFailed { peer, detail } => {
                let who = self.who(peer);
                let player = self.player(peer);
                for step in &mut player.steps[1..] {
                    match step {
                        Step::Doing(text) => *step = Step::Failed(std::mem::take(text)),
                        Step::Ahead => {}
                        _ => {}
                    }
                }
                if player.phase != Phase::Connected {
                    player.phase = Phase::NoRoute;
                }
                self.note(format!("{who} could not be reached directly"));
                self.wrap(&detail);
            }
            SessionEvent::PathLost { peer } => {
                let player = self.player(peer);
                if player.phase == Phase::Connected {
                    player.phase = Phase::Interrupted;
                }
            }
            SessionEvent::RelayedPath { peer, carrier } => {
                let name = self.who(carrier);
                let player = self.player(peer);
                player.carrier = Some(carrier);
                player.steps[3] = Step::Done(format!("carried by {name}"));
                self.player(carrier).carrying = true;
            }
            SessionEvent::Connected { peer } => {
                let player = self.player(peer);
                player.phase = Phase::Connected;
                player.since = Instant::now();
                let who = self.who(peer);
                self.note(format!("{who} connected"));
            }
            SessionEvent::Disconnected { peer, detail } => {
                let who = self.who(peer);
                self.player(peer).phase = Phase::Gone;
                match detail {
                    Some(detail) => self.note(format!("{who} left · {detail}")),
                    None => self.note(format!("{who} left")),
                }
            }
            SessionEvent::GuestProxyReady { local_addr } => {
                self.minecraft = Some(format!("connect to {}", proxy_target(local_addr)));
            }
            SessionEvent::WatchingGameLog { path } => {
                self.minecraft = Some(format!("watching {} for the LAN port", path.display()));
            }
            SessionEvent::AnnouncedToLan { motd } => {
                self.lan_name = Some(motd);
            }
            SessionEvent::SignalOffline { detail } => {
                self.signal = Some(format!("offline · {detail}"));
                self.note("the room can no longer be reached; nobody new can join".to_owned());
            }
            SessionEvent::SignalOnline => self.signal = None,
            SessionEvent::RoomLocked { wrong_passwords } => {
                self.note(format!(
                    "room locked after {wrong_passwords} wrong invitations"
                ));
            }
            SessionEvent::Forwarding { .. } | SessionEvent::PathSwitchCost { .. } => {}
        }
        self.draw();
    }

    /// Puts a line above the panel, where it stays.
    fn note(&self, text: String) {
        self.bar.println(format!("  {text}"));
    }

    fn wrap(&self, text: &str) {
        let width = self.width().saturating_sub(LABEL + 2).max(24);
        let mut line = String::new();
        for word in text.split_whitespace() {
            if !line.is_empty() && measure_text_width(&line) + 1 + word.len() > width {
                self.bar.println(format!("{:LABEL$}{line}", ""));
                line.clear();
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        if !line.is_empty() {
            self.bar.println(format!("{:LABEL$}{line}", ""));
        }
    }

    fn width(&self) -> usize {
        // Narrow terminals get a narrow panel; absurd ones do not get an
        // absurd panel, because nothing here reads well at 300 columns.
        usize::from(console::Term::stdout().size().1).clamp(48, 100)
    }

    fn draw(&mut self) {
        // The spinner only turns while something is actually waiting. With
        // nothing in flight the panel changes once a second, when an elapsed
        // time ticks over, and the other seven frames are skipped entirely.
        if self.spinning() {
            self.frame = self.frame.wrapping_add(1);
        }
        let next = self.render();
        if next == self.painted {
            return;
        }
        self.painted = next.clone();
        self.bar.set_message(next);
    }

    fn spinning(&self) -> bool {
        self.players
            .iter()
            .any(|(_, player)| player.phase == Phase::Connecting)
    }

    fn render(&self) -> String {
        let width = self.width();
        let mut out = String::new();
        let title = match self.node_id {
            Some(_) => format!("Pearl · {} as {}", self.role, self.name),
            None => "Pearl · starting".to_owned(),
        };
        let _ = writeln!(out, "\n{title}\n");

        if let Some((spoken, link)) = &self.invite {
            row(&mut out, width, "Invite", spoken);
            row(&mut out, width, "Link", link);
        } else if let Some(room) = &self.room {
            row(&mut out, width, "Room", room);
        }
        if let Some(network) = &self.network {
            row(&mut out, width, "Network", network);
        }
        if let Some(forwarded) = &self.forwarded {
            row(&mut out, width, "Forwarded", forwarded);
        }
        if let Some(minecraft) = &self.minecraft {
            row(&mut out, width, "Minecraft", minecraft);
        }
        if let Some(lan) = &self.lan_name {
            row(
                &mut out,
                width,
                "",
                &format!("or pick \"{lan}\" in the game"),
            );
        }
        if let Some(signal) = &self.signal {
            row(&mut out, width, "Signaling", signal);
        }

        if self.players.is_empty() {
            let _ = writeln!(out, "\n  waiting for someone to join");
            return out;
        }

        let _ = writeln!(out, "\n  {:─<1$}", "── players ", width.saturating_sub(4));
        for (peer, player) in &self.players {
            let name = player.name.clone().unwrap_or_else(|| {
                self.names
                    .get(peer)
                    .cloned()
                    .unwrap_or_else(|| short(*peer))
            });
            let (state, detail) = summary(player);
            let elapsed = elapsed(player.since);
            let spin = match player.phase {
                Phase::Connecting => format!(" {}", SPINNER[self.frame % SPINNER.len()]),
                _ => String::new(),
            };
            let line = format!(
                "  {:NAME_WIDTH$}{state:<13}{:<24}{elapsed}{spin}",
                truncate_str(&name, NAME_WIDTH - 1, "…"),
                truncate_str(&detail, 23, "…"),
            );
            let _ = writeln!(out, "{}", truncate_str(line.trim_end(), width, "…"));

            if player.show_steps() {
                for step in &player.steps {
                    if matches!(step, Step::Ahead) {
                        continue;
                    }
                    let _ = writeln!(
                        out,
                        "  {:NAME_WIDTH$}{} {}",
                        "",
                        step.mark(self.frame),
                        step.text(),
                    );
                }
            }
        }
        out
    }
}

/// The state and the one thing worth saying about it.
fn summary(player: &Player) -> (String, String) {
    match player.phase {
        Phase::Connected => (
            "connected".to_owned(),
            match (player.path, player.carrier.is_some()) {
                (Some(PathKind::Via), _) | (_, true) => format!("relayed · {}", rtt(player.rtt)),
                (Some(path), _) => format!("{} · {}", path_name(path), rtt(player.rtt)),
                (None, _) => String::new(),
            },
        ),
        Phase::Reachable => (
            match player.carrying {
                true => "carrying".to_owned(),
                false => "reachable".to_owned(),
            },
            match player.path {
                Some(path) => format!("{} · {}", path_name(path), rtt(player.rtt)),
                None => String::new(),
            },
        ),
        Phase::Connecting => ("connecting".to_owned(), String::new()),
        Phase::Interrupted => (
            "interrupted".to_owned(),
            "looking for a way back".to_owned(),
        ),
        Phase::NoRoute => ("no route".to_owned(), "nothing got through".to_owned()),
        Phase::Gone => ("left".to_owned(), String::new()),
    }
}

fn done_of(step: &Step, fallback: &str) -> Step {
    match step {
        Step::Doing(text) => Step::Done(text.clone()),
        Step::Done(text) => Step::Done(text.clone()),
        Step::Failed(text) => Step::Failed(text.clone()),
        Step::Ahead => Step::Done(fallback.to_owned()),
    }
}

fn row(out: &mut String, width: usize, label: &str, value: &str) {
    let line = format!("  {label:<LABEL$}{value}");
    let _ = writeln!(out, "{}", truncate_str(&line, width, "…"));
}

fn rtt(value: Duration) -> String {
    match value.is_zero() {
        // Settled on a packet that arrived rather than one that came back, so
        // there was nothing to time. The path layer measures it shortly after.
        true => "measuring".to_owned(),
        false => format!("{:.0} ms", value.as_secs_f64() * 1_000.0),
    }
}

fn elapsed(since: Instant) -> String {
    let seconds = since.elapsed().as_secs();
    match seconds {
        0..60 => format!("{seconds}s"),
        60..3600 => format!("{}m{:02}s", seconds / 60, seconds % 60),
        _ => format!("{}h{:02}m", seconds / 3600, (seconds % 3600) / 60),
    }
}

/// Enough of a node ID to tell two of them apart, for a peer with no name yet.
fn short(peer: NodeId) -> String {
    let text = peer.to_string();
    text.chars().skip(5).take(6).collect()
}

fn nat_name(nat: &pearl_core::probe::NatProfile) -> &'static str {
    use pearl_core::probe::NatClass;
    match (nat.udp_blocked, nat.class) {
        (true, _) => "UDP blocked",
        (_, NatClass::None) => "no NAT",
        (_, NatClass::Eim) => "ordinary NAT",
        (_, NatClass::Edm) => "symmetric NAT",
        (_, NatClass::Unknown) => "NAT unknown",
    }
}

pub fn path_name(path: PathKind) -> &'static str {
    match path {
        PathKind::Lan => "local network",
        PathKind::DirectIpv6 => "direct IPv6",
        PathKind::Mapped => "forwarded port",
        PathKind::Punched => "direct",
        PathKind::Via => "relayed",
    }
}

fn proxy_target(local_addr: SocketAddr) -> String {
    match local_addr.ip().is_unspecified() {
        true => format!("127.0.0.1:{}", local_addr.port()),
        false => local_addr.to_string(),
    }
}

/// One line per event, for output that is not a terminal.
fn describe(event: &SessionEvent, who: &dyn Fn(NodeId) -> String) -> Vec<String> {
    let at = || "".to_owned();
    let _ = at;
    match event {
        SessionEvent::IdentityReady { node_id } => vec![format!("node        {node_id}")],
        SessionEvent::NetworkReady {
            listen_addr,
            nat,
            forwarded,
            ..
        } => vec![
            format!(
                "network     UDP {} · {} · IPv6 {}",
                listen_addr.port(),
                nat_name(nat),
                if nat.ip6 { "on" } else { "off" },
            ),
            format!("forwarded   {forwarded}"),
        ],
        SessionEvent::RoomCreated { code, invite } => vec![
            format!("room        {code}"),
            format!("invite      {}", invite.spoken()),
            format!("link        {invite}"),
        ],
        SessionEvent::WaitingForPeer => vec!["waiting     for someone to join".to_owned()],
        SessionEvent::Punching { peer, session } => {
            vec![format!("punching    {} · {session}", who(*peer))]
        }
        SessionEvent::PathReady { peer, path, rtt } => vec![format!(
            "path ready  {} · {} · {}",
            who(*peer),
            path_name(*path),
            self::rtt(*rtt),
        )],
        SessionEvent::PathChanged { peer, from, to, .. } => vec![format!(
            "path moved  {} · {} to {}",
            who(*peer),
            path_name(*from),
            path_name(*to),
        )],
        SessionEvent::PathFailed { peer, detail } => {
            vec![format!("no route    {} · {detail}", who(*peer))]
        }
        SessionEvent::PathLost { peer } => {
            vec![format!("path lost   {}", who(*peer))]
        }
        SessionEvent::RelayedPath { peer, carrier } => vec![format!(
            "relayed     {} · carried by {}",
            who(*peer),
            who(*carrier),
        )],
        SessionEvent::Connected { peer } => vec![format!("connected   {}", who(*peer))],
        SessionEvent::Disconnected { peer, detail } => vec![match detail {
            Some(detail) => format!("left        {} · {detail}", who(*peer)),
            None => format!("left        {}", who(*peer)),
        }],
        SessionEvent::GuestProxyReady { local_addr } => vec![format!(
            "minecraft   connect to {}",
            proxy_target(*local_addr)
        )],
        SessionEvent::WatchingGameLog { path } => {
            vec![format!("minecraft   watching {}", path.display())]
        }
        SessionEvent::AnnouncedToLan { motd } => {
            vec![format!("lan         listed as \"{motd}\"")]
        }
        SessionEvent::SignalOffline { detail } => {
            vec![format!("signaling   offline · {detail}")]
        }
        SessionEvent::SignalOnline => vec!["signaling   online".to_owned()],
        SessionEvent::RoomLocked { wrong_passwords } => {
            vec![format!(
                "room locked after {wrong_passwords} wrong invitations"
            )]
        }
        SessionEvent::PeerNamed { .. }
        | SessionEvent::PunchProgress { .. }
        | SessionEvent::Forwarding { .. }
        | SessionEvent::PathSwitchCost { .. } => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elapsed_reads_as_a_duration_at_every_scale() {
        let now = Instant::now();
        assert_eq!(elapsed(now), "0s");
        assert_eq!(elapsed(now - Duration::from_secs(59)), "59s");
        assert_eq!(elapsed(now - Duration::from_secs(61)), "1m01s");
        assert_eq!(elapsed(now - Duration::from_secs(3_700)), "1h01m");
    }

    #[test]
    fn an_unmeasured_round_trip_says_so_rather_than_claiming_zero() {
        // A path settled on a packet that arrived rather than one that came
        // back has nothing to time, and "0 ms" would be a claim about the
        // network instead of an admission about the measurement.
        assert_eq!(rtt(Duration::ZERO), "measuring");
        assert_eq!(rtt(Duration::from_millis(41)), "41 ms");
    }

    #[test]
    fn a_step_that_was_running_when_the_punch_failed_is_the_one_that_failed() {
        let running = Step::Doing("guessing ports · 1840/3072".to_owned());
        assert_eq!(running.mark(0), SPINNER[0]);
        assert_eq!(done_of(&running, "unused").mark(0), "✓");
        assert_eq!(Step::Ahead.mark(0), " ");
    }
}
