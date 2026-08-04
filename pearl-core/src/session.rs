use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use tokio::time::{timeout, timeout_at};

use crate::auth::{AuthenticationMode, GuestAuthentication};
use crate::identity::{Identity, NodeId};
use crate::invite::{Invite, JoinTarget};
use crate::magicsock::MagicSocket;
use crate::probe::{NatProfile, ProbeOptions, ProbeReport};
use crate::punch::{PathKind, PunchConfig, PunchOutcome, SessionId};
use crate::signal::{Peer, ServerMessage, SignalClient, create_room};
use crate::{probe, punch, transport, tunnel};

const QUIC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const CHANNEL_AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const SIGNAL_IDLE_HEARTBEAT: Duration = Duration::from_secs(30);
/// Anyone who learns the punched address can open a QUIC connection, so a
/// failed authentication must not end the host session — otherwise a single
/// bogus connection denies the room to its real guest. Bounded so a peer
/// looping on a wrong secret still terminates with a readable error.
const MAX_REJECTED_GUESTS: usize = 8;
const REJECTED_GUEST_CLOSE_CODE: u32 = 1;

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
    pub minecraft_port: u16,
    pub allow_code_only: bool,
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
    Connected {
        peer: NodeId,
        path: PathKind,
        rtt: Duration,
        authentication: AuthenticationMode,
    },
    GuestProxyReady {
        local_addr: SocketAddr,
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
    let credentials = create_room(&options.session.signal_base, identity.node_id())
        .await
        .context("create signaling room")?;
    let invite = Invite::generate(credentials.code.clone(), identity.node_id())?;
    let mut signal = SignalClient::connect(&options.session.signal_base, &credentials.code)
        .await
        .context("connect host signaling session")?;
    signal
        .hello_host(
            identity.node_id(),
            &credentials.host_token,
            &options.session.display_name,
        )
        .await
        .context("authenticate host signaling session")?;
    let (room, self_id, _) = wait_for_welcome(&mut signal).await?;
    if room != credentials.code || self_id != identity.node_id() {
        bail!("signaling welcome identified a different room or local node");
    }
    signal
        .endpoint(&report)
        .await
        .context("publish host endpoint")?;
    signal
        .forward_capable(&report.nat)
        .await
        .context("publish host forwarding capability")?;

    emit(SessionEvent::RoomCreated {
        code: credentials.code,
        invite: invite.clone(),
        code_only_enabled: options.allow_code_only,
    });
    emit(SessionEvent::WaitingForPeer);

    let command = wait_for_punch(&mut signal, None).await?;
    let peer = command.peer;
    let punched = punch_peer(
        &mut signal,
        &socket,
        &report,
        identity.node_id(),
        command,
        &mut emit,
    )
    .await?;
    let (connection, authenticated) = accept_authenticated_guest(
        &endpoint,
        &identity,
        invite.room_secret(),
        peer,
        options.allow_code_only,
    )
    .await?;

    emit(SessionEvent::Connected {
        peer: authenticated.node_id,
        path: punched.path,
        rtt: punched.rtt,
        authentication: authenticated.mode,
    });

    let minecraft = SocketAddr::from((Ipv4Addr::LOCALHOST, options.minecraft_port));
    let proxy = tunnel::run_host_proxy(connection, minecraft);
    let result = run_established(signal, proxy).await;
    endpoint.close(quinn::VarInt::from_u32(0), b"Pearl host stopped");
    result
}

pub async fn run_join<F>(options: JoinOptions, mut emit: F) -> Result<()>
where
    F: FnMut(SessionEvent),
{
    let (identity, report, socket) = prepare(&options.session, &mut emit).await?;
    let code = options.target.code().to_owned();
    let mut signal = SignalClient::connect(&options.session.signal_base, &code)
        .await
        .context("connect guest signaling session")?;
    signal
        .hello_guest(identity.node_id(), &options.session.display_name)
        .await
        .context("authenticate guest signaling session")?;
    let (room, self_id, peers) = wait_for_welcome(&mut signal).await?;
    if room != code || self_id != identity.node_id() {
        bail!("signaling welcome identified a different room or local node");
    }
    let host = room_host(&peers)?;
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
        .endpoint(&report)
        .await
        .context("publish guest endpoint")?;
    signal
        .forward_capable(&report.nat)
        .await
        .context("publish guest forwarding capability")?;
    emit(SessionEvent::WaitingForPeer);

    let command = wait_for_punch(&mut signal, Some(host.node_id)).await?;
    let punched = punch_peer(
        &mut signal,
        &socket,
        &report,
        identity.node_id(),
        command,
        &mut emit,
    )
    .await?;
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
        path: punched.path,
        rtt: punched.rtt,
        authentication: authenticated.mode,
    });

    let listener =
        tunnel::bind_guest_listener(SocketAddr::from((Ipv4Addr::LOCALHOST, options.local_port)))
            .await?;
    emit(SessionEvent::GuestProxyReady {
        local_addr: listener.local_addr().context("read guest proxy address")?,
    });

    let proxy = tunnel::run_guest_proxy(connection, listener);
    let result = run_established(signal, proxy).await;
    endpoint.close(quinn::VarInt::from_u32(0), b"Pearl guest stopped");
    result
}

/// Accepts guests until one authenticates, rejecting and logging the rest.
async fn accept_authenticated_guest(
    endpoint: &quinn::Endpoint,
    identity: &Identity,
    room_secret: crate::invite::RoomSecret,
    signaled_peer: NodeId,
    allow_code_only: bool,
) -> Result<(quinn::Connection, crate::auth::AuthenticatedPeer)> {
    let mut rejected = 0;
    loop {
        let connection = timeout(QUIC_HANDSHAKE_TIMEOUT, transport::accept_one(endpoint))
            .await
            .context("wait for guest QUIC handshake")??;
        let remote = connection.remote_address();
        let result = timeout(
            CHANNEL_AUTH_TIMEOUT,
            crate::auth::authenticate_host(
                &connection,
                identity,
                room_secret,
                signaled_peer,
                allow_code_only,
            ),
        )
        .await;

        let error = match result {
            Ok(Ok(authenticated)) => {
                tracing::info!(peer = %authenticated.node_id, %remote, "guest authenticated");
                return Ok((connection, authenticated));
            }
            Ok(Err(error)) => error,
            Err(_) => {
                anyhow!("guest did not finish authentication within {CHANNEL_AUTH_TIMEOUT:?}")
            }
        };

        connection.close(
            quinn::VarInt::from_u32(REJECTED_GUEST_CLOSE_CODE),
            b"authentication rejected",
        );
        rejected += 1;
        tracing::warn!(
            %remote,
            rejected,
            "rejected an unauthenticated guest: {error:#}"
        );
        if rejected >= MAX_REJECTED_GUESTS {
            return Err(error).context(format!(
                "{MAX_REJECTED_GUESTS} connections failed authentication; the guest may be using a stale invitation"
            ));
        }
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

async fn wait_for_welcome(signal: &mut SignalClient) -> Result<(String, NodeId, Vec<Peer>)> {
    loop {
        match signal.next().await? {
            ServerMessage::Welcome {
                room,
                self_id,
                peers,
            } => return Ok((room, self_id, peers)),
            ServerMessage::Error { code, msg, diag } => {
                return Err(signal_error(&code, &msg, diag.as_ref()));
            }
            _ => {}
        }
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
    signal: &mut SignalClient,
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

async fn punch_peer<F>(
    signal: &mut SignalClient,
    socket: &Arc<MagicSocket>,
    report: &ProbeReport,
    local: NodeId,
    command: PunchCommand,
    emit: &mut F,
) -> Result<PunchOutcome>
where
    F: FnMut(SessionEvent),
{
    let _session_id: SessionId = command
        .session
        .parse()
        .context("parse signaling punch session ID")?;
    emit(SessionEvent::Punching {
        peer: command.peer,
        session: command.session.clone(),
    });
    let local_nat = report.nat.clone();
    let peer_nat = command.peer_nat.clone();
    let mut probes = socket.subscribe(command.peer);

    match punch::punch_with_nat(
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
    {
        Ok(outcome) => {
            signal
                .path_report(
                    command.peer,
                    Some(outcome.path.report_name()),
                    None,
                    Some(outcome.rtt.as_millis().try_into().unwrap_or(u64::MAX)),
                    None,
                )
                .await
                .context("report active path")?;
            Ok(outcome)
        }
        Err(error) => {
            let detail = error.to_string();
            signal
                .path_report(command.peer, None, None, None, Some(&detail))
                .await
                .context("report unavailable path")?;
            let diagnostics = serde_json::json!({
                "local_nat": local_nat,
                "peer_nat": peer_nat,
            });
            Err(anyhow!(error))
                .with_context(|| format!("establish a direct UDP path; diagnostics: {diagnostics}"))
        }
    }
}

fn signal_error(code: &str, message: &str, diag: Option<&serde_json::Value>) -> anyhow::Error {
    match diag {
        Some(diag) => anyhow!("signaling error {code}: {message}; diagnostics: {diag}"),
        None => anyhow!("signaling error {code}: {message}"),
    }
}

async fn run_established<F>(signal: SignalClient, tunnel: F) -> Result<()>
where
    F: Future<Output = Result<()>>,
{
    let maintenance = maintain_signal(signal);
    tokio::pin!(maintenance);
    tokio::pin!(tunnel);

    tokio::select! {
        result = &mut tunnel => result,
        _ = &mut maintenance => tunnel.await,
    }
}

async fn maintain_signal(mut signal: SignalClient) {
    loop {
        let deadline = tokio::time::Instant::now() + SIGNAL_IDLE_HEARTBEAT;
        match timeout_at(deadline, signal.next()).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) => return,
            Err(_) => {
                if signal.ping().await.is_err() {
                    return;
                }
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
}
