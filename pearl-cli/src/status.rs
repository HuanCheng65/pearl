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

use pearl_core::identity::NodeId;
use pearl_core::probe::Forwarding;
use pearl_core::punch::{PathKind, PunchStage};
use pearl_core::session::SessionEvent;
use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, List, ListItem, Paragraph};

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
static LIVE: Mutex<Option<std::sync::mpsc::Sender<String>>> = Mutex::new(None);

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
            // The screen belongs to the panel while it is up, so a diagnostic
            // written straight to it would tear a hole in the frame. It goes
            // to the panel's own log instead.
            Some(sink) => {
                let _ = sink.send(line);
            }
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

    fn style(&self) -> Style {
        match self {
            Self::Ahead => Style::new().fg(Color::DarkGray),
            Self::Doing(_) => Style::new().fg(Color::Yellow),
            Self::Done(_) => Style::new().fg(Color::Green),
            Self::Failed(_) => Style::new().fg(Color::Red),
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
    /// In the room, with nothing between this machine and them yet.
    ///
    /// For a host this is the moment between a guest saying hello and its
    /// punch starting. For a guest it is the whole session for every player
    /// but the host: the room is a star, so nobody else is ever punched, and
    /// until now the panel answered "who else is here" with silence.
    InRoom,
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
            // Everyone starts as somebody who is merely here. What this
            // machine is doing about them, if anything, follows.
            phase: Phase::InRoom,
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

    /// Takes the player off "interrupted" now that a path answers again.
    ///
    /// The outage is reported the moment it starts, which is right, but only
    /// the path layer knows it ended: it moves the traffic and says so, and
    /// nothing else ever will. Without this the panel keeps showing a
    /// connection that recovered in seconds as broken for the rest of the
    /// session, which is the one thing a player watching it cannot check.
    fn recovered(&mut self) {
        if self.phase == Phase::Interrupted {
            self.phase = Phase::Connected;
        }
    }

    /// Whether this row exists only because the service listed them.
    ///
    /// If it does, the service dropping them from the room is the whole story
    /// and the row goes with it. If anything else is known about them — a path
    /// being punched, a connection, a connection that ended — that came from
    /// watching the network directly, and signaling has no say in it: a player
    /// whose WebSocket dropped is still playing.
    fn only_a_room_member(&self) -> bool {
        self.phase == Phase::InRoom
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

/// Watches for the key that stops the session.
///
/// Raw mode takes Ctrl-C away from the terminal, so the one thing everybody
/// knows how to do would otherwise do nothing at all. Read on a thread of its
/// own because the underlying call blocks, and a blocked reactor would stop
/// the session it is meant to be watching over.
fn watch_for_quit() -> tokio::sync::mpsc::Receiver<()> {
    let (asked, quit) = tokio::sync::mpsc::channel(1);
    std::thread::spawn(move || {
        loop {
            match event::read() {
                Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => {
                    let stop = matches!(key.code, KeyCode::Char('q') | KeyCode::Esc)
                        || (key.modifiers.contains(KeyModifiers::CONTROL)
                            && matches!(key.code, KeyCode::Char('c')));
                    if stop {
                        let _ = asked.blocking_send(());
                        return;
                    }
                }
                Ok(_) => {}
                // The terminal went away, which the session will find out
                // about in its own time.
                Err(_) => return,
            }
        }
    });
    quit
}

/// The panel, or the transcript, depending on where the output goes.
pub enum Output {
    Live(Box<Live>),
    Plain(Plain),
}

impl Output {
    pub fn new(role: &'static str, name: String) -> Self {
        match std::io::stdout().is_terminal() {
            // A terminal that will not give up raw mode or the alternate
            // screen is not one to fight; the transcript works everywhere.
            true => match Live::new(role, name) {
                Ok(live) => Self::Live(Box::new(live)),
                Err(error) => {
                    eprintln!("pearl: falling back to plain output: {error}");
                    Self::Plain(Plain::default())
                }
            },
            false => Self::Plain(Plain::default()),
        }
    }

    pub fn handle(&mut self, event: SessionEvent) {
        match self {
            Self::Live(live) => live.handle(event),
            Self::Plain(plain) => plain.handle(event),
        }
    }

    /// Resolves when somebody asks for the session to stop, and never for a
    /// transcript, whose Ctrl-C still reaches the process the usual way.
    pub async fn stopped(&mut self) {
        match self {
            Self::Live(live) => {
                live.quit.recv().await;
            }
            Self::Plain(_) => std::future::pending().await,
        }
    }

    /// Redraws elapsed times and spinners. Nothing to do for a transcript.
    pub fn tick(&mut self) {
        if let Self::Live(live) = self {
            live.draw();
        }
    }

    /// Puts the terminal back the way it was, and leaves behind the summary
    /// that the alternate screen is about to take with it.
    pub fn finish(self) {
        if let Self::Live(live) = self {
            *LIVE.lock().unwrap_or_else(PoisonError::into_inner) = None;
            let parting = live.parting_words();
            drop(live);
            ratatui::restore();
            for line in parting {
                println!("{line}");
            }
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
        // Naming somebody is also the only word a guest gets about the players
        // it has no connection to, so it is worth a line — but only the first
        // time. Every signaling reconnect renames the whole room, and a
        // transcript that said so each time would be reporting its own
        // plumbing.
        if let SessionEvent::PeerNamed { peer, name } = &event {
            if self.names.insert(*peer, name.clone()).is_none() {
                println!("in the room {name}");
            }
            return;
        }
        for line in describe(&event, &|peer| self.who(peer)) {
            println!("{line}");
        }
    }
}

/// How many past events the panel keeps. The screen shows what fits; the rest
/// is history nobody can scroll back to, so it is bounded rather than kept.
const LOG_DEPTH: usize = 200;

/// The panel.
pub struct Live {
    terminal: DefaultTerminal,
    quit: tokio::sync::mpsc::Receiver<()>,
    diagnostics: std::sync::mpsc::Receiver<String>,
    log: std::collections::VecDeque<String>,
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
}

impl Live {
    fn new(role: &'static str, name: String) -> io::Result<Self> {
        // Raw mode, the alternate screen, and a panic hook that puts the
        // terminal back before anything else runs — a panic that skipped that
        // would leave the shell in raw mode with no echo, which is the one
        // failure a person cannot recover from without knowing to type `reset`.
        let terminal = ratatui::try_init()?;
        let (sink, diagnostics) = std::sync::mpsc::channel();
        *LIVE.lock().unwrap_or_else(PoisonError::into_inner) = Some(sink);
        Ok(Self {
            terminal,
            quit: watch_for_quit(),
            diagnostics,
            log: std::collections::VecDeque::new(),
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
        })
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
                    // Worth its own line rather than reading as a refusal: the
                    // router did forward the port, and that still helps a
                    // punch even though the address it gave out is unreachable.
                    Forwarding::Inner { protocol } => {
                        format!("{protocol} · router only · a second NAT is in the way")
                    }
                    Forwarding::Misplaced { protocol } => {
                        format!("{protocol} · gave a port this socket does not use")
                    }
                    Forwarding::Granted { address, protocol } => format!("{address} · {protocol}"),
                });
            }
            SessionEvent::RoomCreated { code, invite } => {
                self.room = Some(code);
                self.invite = Some((invite.spoken(), invite.to_string()));
            }
            SessionEvent::PeerNamed { peer, name } => {
                self.names.insert(peer, name.clone());
                // Creates the row if this is the first word of them. Being in
                // the room is worth a line of its own; a guest has no other
                // reason to ever hear about the other players.
                self.player(peer).name = Some(name);
            }
            SessionEvent::PeerLeftRoom { peer } => {
                self.players
                    .retain(|(id, player)| *id != peer || !player.only_a_room_member());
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
                if matches!(player.phase, Phase::InRoom | Phase::Connecting) {
                    player.phase = Phase::Reachable;
                }
                player.recovered();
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
                player.recovered();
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
            SessionEvent::WaitingForCarrier { peer } => {
                self.player(peer).steps[3] =
                    Step::Doing("waiting for somebody who can carry".to_owned());
                self.note(
                    "Staying in the room. A third player who can reach both of you \
                     will connect you as soon as they join."
                        .to_owned(),
                );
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
            SessionEvent::WatchingForLanWorld => {
                self.minecraft = Some("waiting for a world opened to LAN".to_owned());
            }
            SessionEvent::FoundLanWorld { motd, address } => {
                self.minecraft = Some(format!("forwarding to \"{motd}\" at {address}"));
            }
            SessionEvent::SharingPort { port } => {
                self.minecraft = match port {
                    Some(port) => Some(format!("forwarding to 127.0.0.1:{port}, named by hand")),
                    None => Some("back to following the game".to_owned()),
                };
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

    /// Records something worth keeping. The log pane wraps and scrolls it.
    fn note(&mut self, text: String) {
        self.log.push_back(text);
        while self.log.len() > LOG_DEPTH {
            self.log.pop_front();
        }
    }

    fn wrap(&mut self, text: &str) {
        self.note(text.to_owned());
    }

    fn draw(&mut self) {
        while let Ok(line) = self.diagnostics.try_recv() {
            self.note(line);
        }
        if self.spinning() {
            self.frame = self.frame.wrapping_add(1);
        }

        let header = self.header();
        let players = self.player_rows();
        let log: Vec<String> = self.log.iter().rev().take(64).rev().cloned().collect();
        let title = match self.node_id {
            Some(_) => format!(" Pearl · {} as {} ", self.role, self.name),
            None => " Pearl · starting ".to_owned(),
        };

        // Whatever goes wrong drawing a frame, the session underneath it is
        // still running and is the part that matters.
        let _ = self.terminal.draw(|frame| {
            let [top, middle, bottom] = Layout::vertical([
                Constraint::Length(header.len() as u16 + 2),
                Constraint::Min(4),
                Constraint::Percentage(40),
            ])
            .areas(frame.area());

            frame.render_widget(
                Paragraph::new(header).block(Block::bordered().title(title.clone())),
                top,
            );
            frame.render_widget(
                List::new(players).block(Block::bordered().title(" players ")),
                middle,
            );
            // Wrapped here rather than truncated, because the useful half of
            // a diagnostic is usually the end of it. Only the width inside the
            // border is known at this point, which is why it happens here.
            let width = usize::from(bottom.width.saturating_sub(4)).max(20);
            let wrapped: Vec<ListItem> = log
                .iter()
                .flat_map(|line| wrap_to(line, width))
                .map(|line| ListItem::new(Line::raw(line)))
                .collect();
            // Scrolled to the end: what just happened is what somebody is
            // looking for, and there is no scrolling back for the rest.
            let shown = usize::from(bottom.height.saturating_sub(2));
            let start = wrapped.len().saturating_sub(shown);
            frame.render_widget(
                List::new(wrapped[start..].to_vec())
                    .block(Block::bordered().title(" what happened · q to stop ")),
                bottom,
            );
        });
    }

    fn spinning(&self) -> bool {
        self.players
            .iter()
            .any(|(_, player)| player.phase == Phase::Connecting)
    }

    fn header(&self) -> Vec<Line<'static>> {
        let mut rows = Vec::new();
        if let Some((spoken, link)) = &self.invite {
            rows.push(field("Invite", spoken, Style::new().fg(Color::Cyan)));
            rows.push(field("Link", link, Style::new()));
        } else if let Some(room) = &self.room {
            rows.push(field("Room", room, Style::new().fg(Color::Cyan)));
        }
        for (label, value) in [
            ("Network", self.network.as_ref()),
            ("Forwarded", self.forwarded.as_ref()),
            ("Minecraft", self.minecraft.as_ref()),
            ("Signaling", self.signal.as_ref()),
        ] {
            if let Some(value) = value {
                rows.push(field(label, value, Style::new()));
            }
        }
        if let Some(lan) = &self.lan_name {
            rows.push(field(
                "",
                &format!("or pick \"{lan}\" in the game"),
                Style::new(),
            ));
        }
        if rows.is_empty() {
            rows.push(Line::raw("  looking at this network"));
        }
        rows
    }

    fn player_rows(&self) -> Vec<ListItem<'static>> {
        if self.players.is_empty() {
            return vec![ListItem::new(Line::raw("  waiting for someone to join"))];
        }
        let mut rows = Vec::new();
        for (peer, player) in &self.players {
            let name = player.name.clone().unwrap_or_else(|| {
                self.names
                    .get(peer)
                    .cloned()
                    .unwrap_or_else(|| short(*peer))
            });
            let (state, detail) = summary(player);
            let spin = match player.phase {
                Phase::Connecting => SPINNER[self.frame % SPINNER.len()],
                _ => " ",
            };
            rows.push(ListItem::new(Line::from(vec![
                Span::raw("  "),
                Span::styled(
                    format!("{name:<NAME_WIDTH$}"),
                    Style::new().add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!("{state:<12}"), state_style(player.phase)),
                Span::raw(format!("{detail:<24}")),
                Span::styled(
                    format!("{:<8}", elapsed(player.since)),
                    Style::new().fg(Color::DarkGray),
                ),
                Span::raw(spin),
            ])));
            if player.show_steps() {
                for step in &player.steps {
                    if matches!(step, Step::Ahead) {
                        continue;
                    }
                    rows.push(ListItem::new(Line::from(vec![
                        Span::raw(format!("{:NAME_WIDTH$}    ", "")),
                        Span::styled(step.mark(self.frame).to_owned(), step.style()),
                        Span::raw(format!(" {}", step.text())),
                    ])));
                }
            }
        }
        rows
    }

    /// What is worth printing on the real screen once the panel is gone.
    fn parting_words(&self) -> Vec<String> {
        let mut lines = vec![String::new()];
        for (peer, player) in &self.players {
            let name = player.name.clone().unwrap_or_else(|| short(*peer));
            let (state, detail) = summary(player);
            lines.push(format!("  {name:<NAME_WIDTH$}{state:<12}{detail}"));
        }
        for line in self.log.iter().rev().take(8).rev() {
            lines.push(format!("  {line}"));
        }
        lines
    }
}

/// Breaks a line to `width`, indenting what carries over so a wrapped
/// diagnostic still reads as one entry rather than several.
fn wrap_to(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::from("  ");
    for word in text.split_whitespace() {
        if current.trim().is_empty() {
            current.push_str(word);
            continue;
        }
        if current.chars().count() + 1 + word.chars().count() > width {
            lines.push(std::mem::replace(&mut current, format!("{:6}", "")));
        }
        if !current.trim().is_empty() {
            current.push(' ');
        }
        current.push_str(word);
    }
    if !current.trim().is_empty() {
        lines.push(current);
    }
    lines
}

fn field(label: &str, value: &str, style: Style) -> Line<'static> {
    Line::from(vec![
        Span::raw("  "),
        Span::styled(format!("{label:<LABEL$}"), Style::new().fg(Color::DarkGray)),
        Span::styled(value.to_owned(), style),
    ])
}

fn state_style(phase: Phase) -> Style {
    match phase {
        Phase::InRoom => Style::new().fg(Color::DarkGray),
        Phase::Connected => Style::new().fg(Color::Green),
        Phase::Reachable => Style::new().fg(Color::Cyan),
        Phase::Connecting => Style::new().fg(Color::Yellow),
        Phase::Interrupted => Style::new().fg(Color::Yellow),
        Phase::NoRoute => Style::new().fg(Color::Red),
        Phase::Gone => Style::new().fg(Color::DarkGray),
    }
}

/// The state and the one thing worth saying about it.
fn summary(player: &Player) -> (String, String) {
    match player.phase {
        // No path of our own to them, and none wanted: in a star room a guest
        // reaches the host and nobody else. What they are doing about the host
        // is their business, and this machine cannot see it.
        Phase::InRoom => (
            match player.carrying {
                true => "carrying".to_owned(),
                false => "in the room".to_owned(),
            },
            String::new(),
        ),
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
        SessionEvent::WaitingForCarrier { peer } => {
            vec![format!(
                "waiting     {} · for somebody who can carry",
                who(*peer)
            )]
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
        SessionEvent::WatchingForLanWorld => {
            vec!["minecraft   waiting for a world opened to LAN".to_owned()]
        }
        SessionEvent::FoundLanWorld { motd, address } => {
            vec![format!("minecraft   forwarding to \"{motd}\" at {address}")]
        }
        SessionEvent::SharingPort { port } => vec![match port {
            Some(port) => format!("sharing     127.0.0.1:{port}, named by hand"),
            None => "sharing     back to following the game".to_owned(),
        }],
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
        SessionEvent::PeerLeftRoom { peer } => {
            vec![format!("left room   {}", who(*peer))]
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

    /// The outage is reported once and the recovery only ever shows up as a
    /// path, so a panel that does not read one as the end of the other tells a
    /// player their game is broken while they are playing it.
    #[test]
    fn a_player_whose_path_came_back_stops_being_shown_as_interrupted() {
        let mut player = Player::new();
        player.phase = Phase::Connected;
        player.phase = Phase::Interrupted;
        player.recovered();
        assert_eq!(player.phase, Phase::Connected);
    }

    /// Only an established connection returns to one. A path answering says
    /// nothing about a player who never got as far as being connected.
    #[test]
    fn a_path_does_not_promote_a_player_who_was_never_connected() {
        for phase in [
            Phase::Connecting,
            Phase::Reachable,
            Phase::NoRoute,
            Phase::Gone,
        ] {
            let mut player = Player::new();
            player.phase = phase;
            player.recovered();
            assert_eq!(player.phase, phase);
        }
    }

    /// A guest punches the host and nobody else, so every other player in the
    /// room is known by name and by nothing else. That is still worth a row —
    /// "who else is in here" is the question a lobby answers — and losing the
    /// room is the only thing that can retire it.
    #[test]
    fn a_player_known_only_from_the_room_is_shown_and_dropped_with_the_room() {
        let member = Player::new();
        assert_eq!(member.phase, Phase::InRoom);
        assert_eq!(summary(&member).0, "in the room");
        assert!(member.only_a_room_member());

        // Signaling drops constantly and the room forgets a member the moment
        // its socket goes. The connection does not go with it.
        for phase in [
            Phase::Connecting,
            Phase::Reachable,
            Phase::Connected,
            Phase::Interrupted,
            Phase::NoRoute,
            Phase::Gone,
        ] {
            let mut player = Player::new();
            player.phase = phase;
            assert!(!player.only_a_room_member(), "{phase:?} was thrown away");
        }
    }

    #[test]
    fn a_step_that_was_running_when_the_punch_failed_is_the_one_that_failed() {
        let running = Step::Doing("guessing ports · 1840/3072".to_owned());
        assert_eq!(running.mark(0), SPINNER[0]);
        assert_eq!(done_of(&running, "unused").mark(0), "✓");
        assert_eq!(Step::Ahead.mark(0), " ");
    }
}
