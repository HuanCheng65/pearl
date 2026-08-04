use std::collections::HashSet;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout};

use crate::auth::{AuthenticationMode, GuestAuthentication};
use crate::gamelog::{self, MinecraftTarget};
use crate::identity::{Identity, NodeId};
use crate::invite::{Invite, JoinTarget};
use crate::magicsock::MagicSocket;
use crate::probe::{NatProfile, ProbeOptions, ProbeReport};
use crate::punch::{PathKind, PunchConfig, PunchOutcome, SessionId};
use crate::signal::{Peer, ServerMessage, SignalRole, SignalSession, create_room, signal_error};
use crate::{lan, probe, punch, transport, tunnel};

const QUIC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const CHANNEL_AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const SIGNAL_IDLE_HEARTBEAT: Duration = Duration::from_secs(30);
const REJECTED_GUEST_CLOSE_CODE: u32 = 1;
/// How long a rejected guest gets to read why before its connection goes away.
const REJECTION_GRACE: Duration = Duration::from_secs(1);
/// How often the machine's addresses are compared against what the room was
/// told. Cheap enough to run often, since it is one syscall.
const ADDRESS_CHECK_INTERVAL: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
pub struct SessionOptions {
    pub signal_base: String,
    pub identity_path: Option<PathBuf>,
    pub display_name: String,
    pub probe: ProbeOptions,
}

#[derive(Debug, Clone)]
pub struct HostOptions {
    pub session: SessionOptions,
    /// Where the world is. A fixed port when the player read it off the game's
    /// chat line, or a log to watch when they would rather not.
    pub minecraft: MinecraftSource,
    pub allow_code_only: bool,
}

/// How the host learns which port to forward to.
#[derive(Debug, Clone)]
pub enum MinecraftSource {
    Port(u16),
    /// The game's log file, followed for the line it prints when a world is
    /// opened to LAN.
    Log(PathBuf),
}

#[derive(Debug, Clone)]
pub struct JoinOptions {
    pub session: SessionOptions,
    pub target: JoinTarget,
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
    },
    RoomCreated {
        code: String,
        invite: Invite,
        code_only_enabled: bool,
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
    Connected {
        peer: NodeId,
        authentication: AuthenticationMode,
    },
    Disconnected {
        peer: NodeId,
        detail: Option<String>,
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

pub async fn run_host<F>(options: HostOptions, mut emit: F) -> Result<()>
where
    F: FnMut(SessionEvent),
{
    let (identity, report, socket) = prepare(&options.session, &mut emit).await?;
    let endpoint = transport::host_endpoint(socket.clone(), &identity)
        .context("configure host QUIC endpoint")?;
    let (minecraft, _log_watcher) = match &options.minecraft {
        MinecraftSource::Port(port) => (
            MinecraftTarget::fixed(SocketAddr::from((Ipv4Addr::LOCALHOST, *port))),
            None,
        ),
        MinecraftSource::Log(path) => {
            let (target, handle) = gamelog::watch_log(path.clone());
            emit(SessionEvent::WatchingGameLog { path: path.clone() });
            (target, Some(handle))
        }
    };
    let credentials = create_room(&options.session.signal_base, identity.node_id())
        .await
        .context("create signaling room")?;
    let invite = Invite::generate(credentials.code.clone(), identity.node_id())?;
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
        code_only_enabled: options.allow_code_only,
    });
    emit(SessionEvent::WaitingForPeer);

    let result = serve_guests(
        HostSession {
            identity,
            socket,
            endpoint: &endpoint,
            report,
            probe: options.session.probe.clone(),
            room_secret: invite.room_secret(),
            minecraft,
            allow_code_only: options.allow_code_only,
        },
        signal,
        &mut emit,
    )
    .await;
    endpoint.close(quinn::VarInt::from_u32(0), b"Pearl host stopped");
    result
}

struct HostSession<'a> {
    identity: Identity,
    socket: Arc<MagicSocket>,
    endpoint: &'a quinn::Endpoint,
    report: ProbeReport,
    probe: ProbeOptions,
    room_secret: crate::invite::RoomSecret,
    minecraft: MinecraftTarget,
    allow_code_only: bool,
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
}

impl AddressWatch {
    fn new(socket: Arc<MagicSocket>, options: ProbeOptions) -> Self {
        Self {
            socket,
            options,
            known: probe::local_addresses().unwrap_or_default(),
            next_check: Instant::now() + ADDRESS_CHECK_INTERVAL,
            refresh: JoinSet::new(),
        }
    }

    /// Starts a re-probe if the addresses moved since the last look.
    fn tick(&mut self) {
        self.next_check = Instant::now() + ADDRESS_CHECK_INTERVAL;
        let Ok(addresses) = probe::local_addresses() else {
            return;
        };
        if addresses == self.known {
            return;
        }
        tracing::info!(
            before = self.known.len(),
            after = addresses.len(),
            "local addresses changed; re-probing",
        );
        self.known = addresses;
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
async fn publish_refresh(
    joined: std::result::Result<io::Result<ProbeReport>, tokio::task::JoinError>,
    signal: &mut Option<SignalSession>,
) -> Option<ProbeReport> {
    match joined {
        Ok(Ok(report)) => {
            if let Some(client) = signal.as_mut() {
                let _ = client.publish(&report.candidates, &report.nat).await;
            }
            Some(report)
        }
        Ok(Err(error)) => {
            tracing::warn!("could not re-probe after an address change: {error}");
            None
        }
        Err(error) => {
            tracing::warn!("the re-probe task panicked: {error}");
            None
        }
    }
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
    emit: &mut F,
) -> Result<()>
where
    F: FnMut(SessionEvent),
{
    // Signaling reconnects on its own. It only becomes `None` when the room is
    // gone for good, which stops new guests from arriving but must not disturb
    // the ones already connected: an established path never depended on it.
    let mut signal = Some(signal);
    let signaled = Arc::new(Mutex::new(HashSet::new()));
    let mut punches = JoinSet::new();
    let mut handshakes = JoinSet::new();
    let mut tunnels = JoinSet::new();
    let mut heartbeat = Instant::now() + SIGNAL_IDLE_HEARTBEAT;
    let mut addresses = AddressWatch::new(session.socket.clone(), session.probe.clone());

    loop {
        tokio::select! {
            message = next_signal_message(&mut signal) => {
                heartbeat = Instant::now() + SIGNAL_IDLE_HEARTBEAT;
                match message {
                    Ok(ServerMessage::PunchGo { session: punch_session, peer, peer_endpoint, start_at }) => {
                        signaled
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(peer);
                        emit(SessionEvent::Punching { peer, session: punch_session.clone() });
                        punches.spawn(punch_task(
                            session.socket.clone(),
                            session.identity.node_id(),
                            session.report.nat.clone(),
                            PunchCommand {
                                session: punch_session,
                                peer,
                                candidates: peer_endpoint.candidates,
                                peer_nat: peer_endpoint.nat,
                                start_at,
                            },
                        ));
                    }
                    Ok(ServerMessage::PeerLeft { node_id }) => {
                        signaled
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .remove(&node_id);
                    }
                    // A reconnect starts the room's membership afresh, so the
                    // snapshot replaces what came before rather than adding to it.
                    Ok(ServerMessage::Welcome { peers, .. }) => {
                        *signaled.lock().unwrap_or_else(PoisonError::into_inner) =
                            peers.iter().map(|peer| peer.node_id).collect();
                        emit(SessionEvent::SignalOnline);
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
                    session.room_secret,
                    signaled.clone(),
                    session.allow_code_only,
                ));
            }
            Some(joined) = punches.join_next() => {
                let report = joined.context("hole-punch task panicked")?;
                match report.outcome {
                    Ok(outcome) => {
                        emit(SessionEvent::PathReady {
                            peer: report.peer,
                            path: outcome.path,
                            rtt: outcome.rtt,
                        });
                        report_path(&mut signal, report.peer, Some(&outcome), None).await;
                    }
                    Err(error) => {
                        let detail = format!("{error:#}");
                        emit(SessionEvent::PathFailed { peer: report.peer, detail: detail.clone() });
                        report_path(&mut signal, report.peer, None, Some(&detail)).await;
                    }
                }
            }
            Some(joined) = handshakes.join_next() => {
                let handshake = joined.context("guest handshake task panicked")?;
                match handshake.outcome {
                    Ok((connection, authenticated)) => {
                        tracing::info!(
                            peer = %authenticated.node_id,
                            remote = %handshake.remote,
                            "guest authenticated",
                        );
                        emit(SessionEvent::Connected {
                            peer: authenticated.node_id,
                            authentication: authenticated.mode,
                        });
                        tunnels.spawn(tunnel_task(
                            authenticated.node_id,
                            connection,
                            session.minecraft.clone(),
                        ));
                    }
                    Err(error) => {
                        tracing::warn!(
                            remote = %handshake.remote,
                            "rejected an unauthenticated guest: {error:#}",
                        );
                    }
                }
            }
            Some(joined) = tunnels.join_next() => {
                let exit = joined.context("guest tunnel task panicked")?;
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
            _ = sleep_until(addresses.next_check) => addresses.tick(),
            Some(joined) = addresses.refresh.join_next() => {
                if let Some(report) = publish_refresh(joined, &mut signal).await {
                    emit(SessionEvent::NetworkReady {
                        listen_addr: report.listen_addr,
                        nat: report.nat.clone(),
                    });
                    session.report = report;
                }
            }
        }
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
    detail: Option<&str>,
) {
    let Some(client) = signal.as_mut() else {
        return;
    };
    let _ = client
        .path_report(
            peer,
            outcome.map(|outcome| outcome.path.report_name()),
            None,
            outcome.map(|outcome| outcome.rtt.as_millis().try_into().unwrap_or(u64::MAX)),
            detail,
        )
        .await;
}

struct PunchReport {
    peer: NodeId,
    outcome: Result<PunchOutcome>,
}

async fn punch_task(
    socket: Arc<MagicSocket>,
    local: NodeId,
    local_nat: NatProfile,
    command: PunchCommand,
) -> PunchReport {
    let peer = command.peer;
    PunchReport {
        peer,
        outcome: punch_peer(&socket, local, local_nat, command).await,
    }
}

struct GuestHandshake {
    remote: SocketAddr,
    outcome: Result<(quinn::Connection, crate::auth::AuthenticatedPeer)>,
}

/// Completes one guest's QUIC handshake and channel authentication.
///
/// Anyone who learns the punched address can open a QUIC connection, so a
/// rejection here is routine and only ever costs the connection it belongs to.
async fn handshake_task(
    incoming: quinn::Incoming,
    identity: Identity,
    room_secret: crate::invite::RoomSecret,
    signaled: Arc<Mutex<HashSet<NodeId>>>,
    allow_code_only: bool,
) -> GuestHandshake {
    let remote = incoming.remote_address();
    let outcome = async {
        let connection = timeout(QUIC_HANDSHAKE_TIMEOUT, incoming)
            .await
            .context("wait for guest QUIC handshake")?
            .context("accept guest QUIC connection")?;
        let peers = signaled
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let authenticated = timeout(
            CHANNEL_AUTH_TIMEOUT,
            crate::auth::authenticate_host(
                &connection,
                &identity,
                room_secret,
                &peers,
                allow_code_only,
            ),
        )
        .await
        .with_context(|| {
            format!("guest did not finish authentication within {CHANNEL_AUTH_TIMEOUT:?}")
        })?;
        match authenticated {
            Ok(authenticated) => Ok((connection, authenticated)),
            Err(error) => {
                // Closing straight away discards the rejection the guest was
                // just sent, leaving it to report "connection closed" instead
                // of why. Give it a moment to read and hang up on its own.
                let _ = timeout(REJECTION_GRACE, connection.closed()).await;
                connection.close(
                    quinn::VarInt::from_u32(REJECTED_GUEST_CLOSE_CODE),
                    b"authentication rejected",
                );
                Err(error)
            }
        }
    }
    .await;
    GuestHandshake { remote, outcome }
}

struct TunnelExit {
    peer: NodeId,
    result: Result<()>,
}

async fn tunnel_task(
    peer: NodeId,
    connection: quinn::Connection,
    minecraft: MinecraftTarget,
) -> TunnelExit {
    TunnelExit {
        peer,
        result: tunnel::run_host_proxy(connection, minecraft).await,
    }
}

pub async fn run_join<F>(options: JoinOptions, mut emit: F) -> Result<()>
where
    F: FnMut(SessionEvent),
{
    let (identity, report, socket) = prepare(&options.session, &mut emit).await?;
    let code = options.target.code().to_owned();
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
    let (expected_host, authentication) = match options.target.invite() {
        Some(invite) => (
            transport::HostIdentity::Fingerprint(invite.host_fingerprint()),
            GuestAuthentication::SecureInvite(invite.room_secret()),
        ),
        None => (
            transport::HostIdentity::SignalServer(host.node_id),
            GuestAuthentication::SignalServer,
        ),
    };
    // Built before punching, not after: the endpoint is what drives the magic
    // socket's receive path, so without it no probe frame is ever seen.
    let endpoint = transport::client_endpoint(socket.clone(), &identity, expected_host)
        .context("configure guest QUIC endpoint")?;

    signal
        .publish(&report.candidates, &report.nat)
        .await
        .context("publish guest endpoint")?;
    emit(SessionEvent::WaitingForPeer);

    let command = wait_for_punch(&mut signal, Some(host.node_id)).await?;
    // From here on signaling is optional: it can drop without disturbing a
    // path that is already up.
    let mut signal = Some(signal);
    let peer = command.peer;
    emit(SessionEvent::Punching {
        peer,
        session: command.session.clone(),
    });
    let punched = punch_peer(&socket, identity.node_id(), report.nat.clone(), command).await;
    let punched = match punched {
        Ok(punched) => {
            emit(SessionEvent::PathReady {
                peer,
                path: punched.path,
                rtt: punched.rtt,
            });
            report_path(&mut signal, peer, Some(&punched), None).await;
            punched
        }
        Err(error) => {
            let detail = format!("{error:#}");
            emit(SessionEvent::PathFailed {
                peer,
                detail: detail.clone(),
            });
            report_path(&mut signal, peer, None, Some(&detail)).await;
            return Err(error);
        }
    };
    let connection = timeout(
        QUIC_HANDSHAKE_TIMEOUT,
        transport::connect_one(&endpoint, punched.peer_addr),
    )
    .await
    .context("wait for host QUIC handshake")??;
    let authenticated = timeout(
        CHANNEL_AUTH_TIMEOUT,
        crate::auth::authenticate_guest(&connection, &identity, authentication),
    )
    .await
    .context("wait for channel authentication")??;

    emit(SessionEvent::Connected {
        peer: authenticated.node_id,
        authentication: authenticated.mode,
    });

    let listener =
        tunnel::bind_guest_listener(SocketAddr::from((Ipv4Addr::LOCALHOST, options.local_port)))
            .await?;
    let local_addr = listener.local_addr().context("read guest proxy address")?;
    emit(SessionEvent::GuestProxyReady { local_addr });

    // The room now looks like a LAN world to the game, so it shows up in the
    // multiplayer list instead of having to be typed into Direct Connection.
    let motd = lan_room_name(&host_name);
    let announcer = tokio::spawn(lan::announce(motd.clone(), local_addr.port()));
    emit(SessionEvent::AnnouncedToLan { motd });

    let proxy = tunnel::run_guest_proxy(connection, listener);
    let result =
        run_established(signal, socket.clone(), options.session.probe.clone(), proxy).await;
    announcer.abort();
    endpoint.close(quinn::VarInt::from_u32(0), b"Pearl guest stopped");
    result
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

async fn wait_for_punch(
    signal: &mut SignalSession,
    expected_peer: Option<NodeId>,
) -> Result<PunchCommand> {
    loop {
        match signal.next().await? {
            ServerMessage::PunchGo {
                session,
                peer,
                peer_endpoint,
                start_at,
            } => {
                if expected_peer.is_some_and(|expected| expected != peer) {
                    bail!("signaling punch command identified an unexpected peer");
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
            _ => {}
        }
    }
}

async fn punch_peer(
    socket: &Arc<MagicSocket>,
    local: NodeId,
    local_nat: NatProfile,
    command: PunchCommand,
) -> Result<PunchOutcome> {
    let _session_id: SessionId = command
        .session
        .parse()
        .context("parse signaling punch session ID")?;
    let peer_nat = command.peer_nat.clone();
    let mut probes = socket.subscribe(command.peer);

    punch::punch_with_nat(
        socket.clone(),
        &mut probes,
        local,
        command.peer,
        &command.candidates,
        command.start_at,
        local_nat.class,
        peer_nat.class,
        PunchConfig::default(),
    )
    .await
    .map_err(anyhow::Error::from)
    .with_context(|| {
        let diagnostics = serde_json::json!({
            "local_nat": local_nat,
            "peer_nat": peer_nat,
        });
        format!("establish a direct UDP path; diagnostics: {diagnostics}")
    })
}

async fn run_established<F>(
    signal: Option<SignalSession>,
    socket: Arc<MagicSocket>,
    probe_options: ProbeOptions,
    tunnel: F,
) -> Result<()>
where
    F: Future<Output = Result<()>>,
{
    let Some(signal) = signal else {
        return tunnel.await;
    };
    let maintenance = maintain_signal(signal, socket, probe_options);
    tokio::pin!(maintenance);
    tokio::pin!(tunnel);

    tokio::select! {
        result = &mut tunnel => result,
        _ = &mut maintenance => tunnel.await,
    }
}

/// Keeps the guest's room membership alive and its addresses current.
async fn maintain_signal(
    signal: SignalSession,
    socket: Arc<MagicSocket>,
    probe_options: ProbeOptions,
) {
    let mut signal = Some(signal);
    let mut addresses = AddressWatch::new(socket, probe_options);
    let mut heartbeat = Instant::now() + SIGNAL_IDLE_HEARTBEAT;
    loop {
        tokio::select! {
            message = next_signal_message(&mut signal) => {
                heartbeat = Instant::now() + SIGNAL_IDLE_HEARTBEAT;
                if let Err(error) = message {
                    tracing::warn!("the room is no longer reachable through signaling: {error:#}");
                    signal = None;
                }
            }
            _ = sleep_until(heartbeat) => {
                heartbeat = Instant::now() + SIGNAL_IDLE_HEARTBEAT;
                if let Some(client) = signal.as_mut() {
                    let _ = client.ping().await;
                }
            }
            _ = sleep_until(addresses.next_check) => addresses.tick(),
            Some(joined) = addresses.refresh.join_next() => {
                publish_refresh(joined, &mut signal).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(role: &str) -> Peer {
        Peer {
            node_id: Identity::generate().unwrap().node_id(),
            role: role.to_owned(),
            display_name: role.to_owned(),
            endpoint: None,
            forward_capable: false,
        }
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

    /// Anyone who learns the punched address can open a QUIC connection, so a
    /// wrong secret has to cost that connection and nothing else. The room
    /// stays open and the next guest — the real one — still gets in.
    #[tokio::test]
    async fn a_rejected_guest_leaves_the_room_open() {
        use crate::auth::{GuestAuthentication, authenticate_guest};
        use crate::invite::{HostFingerprint, RoomSecret};
        use crate::network::SocketSet;

        let host_identity = Identity::generate().unwrap();
        let secret = RoomSecret::from_bytes([3; 16]);
        let host_socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let endpoint = transport::host_endpoint(host_socket, &host_identity).unwrap();
        let host_addr =
            SocketAddr::from((Ipv4Addr::LOCALHOST, endpoint.local_addr().unwrap().port()));
        let expected = transport::HostIdentity::Fingerprint(HostFingerprint::from_node_id(
            host_identity.node_id(),
        ));

        let accepting = endpoint.clone();
        let identity = host_identity.clone();
        let host = tokio::spawn(async move {
            let mut outcomes = Vec::new();
            let mut accepted = Vec::new();
            for _ in 0..2 {
                let incoming = accepting.accept().await.expect("the room stays open");
                let handshake = handshake_task(
                    incoming,
                    identity.clone(),
                    secret,
                    Arc::new(Mutex::new(HashSet::new())),
                    false,
                )
                .await;
                outcomes.push(handshake.outcome.is_ok());
                // Held open: dropping the connection here would cut the guest
                // off before it reads the result the host just sent.
                accepted.extend(handshake.outcome.ok());
            }
            (outcomes, accepted)
        });

        for (attempt, guest_secret) in [RoomSecret::from_bytes([9; 16]), secret]
            .into_iter()
            .enumerate()
        {
            let guest_identity = Identity::generate().unwrap();
            let guest_socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
            let guest =
                transport::client_endpoint(guest_socket, &guest_identity, expected).unwrap();
            let connection = timeout(
                Duration::from_secs(5),
                transport::connect_one(&guest, host_addr),
            )
            .await
            .expect("the host answers both guests")
            .expect("the QUIC handshake succeeds either way");
            let authenticated = timeout(
                Duration::from_secs(5),
                authenticate_guest(
                    &connection,
                    &guest_identity,
                    GuestAuthentication::SecureInvite(guest_secret),
                ),
            )
            .await
            .expect("authentication does not hang");
            match (attempt, &authenticated) {
                (0, Err(error)) => assert!(
                    error.to_string().contains("proof was rejected"),
                    "the guest learns why it was turned away, not just that it was: {error:#}",
                ),
                (1, Ok(_)) => {}
                _ => panic!("attempt {attempt} gave the wrong result: {authenticated:?}"),
            }
            guest.close(quinn::VarInt::from_u32(0), b"test complete");
        }

        let (outcomes, accepted) = timeout(Duration::from_secs(5), host)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(outcomes, vec![false, true]);
        assert_eq!(
            accepted.len(),
            1,
            "only the guest with the room secret got in"
        );
    }
}
