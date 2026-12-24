use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until};

use anyhow::{Context, Result, bail};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use reqwest::{Client, StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::USER_AGENT;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

use crate::identity::NodeId;
use crate::ports::{Heard, PortRoom};
use crate::probe::{Candidate, NatClass, NatProfile, ProbeReport};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
const PEARL_USER_AGENT: &str = concat!("pearl/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone, Deserialize)]
pub struct RoomCredentials {
    pub code: String,
    pub host_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Endpoint {
    pub candidates: Vec<Candidate>,
    pub nat: NatProfile,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Peer {
    pub node_id: NodeId,
    pub role: String,
    pub display_name: String,
    #[serde(default)]
    pub endpoint: Option<Endpoint>,
    #[serde(default)]
    pub forward_capable: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type")]
pub enum ServerMessage {
    #[serde(rename = "welcome")]
    Welcome {
        room: String,
        #[serde(rename = "self")]
        self_id: NodeId,
        peers: Vec<Peer>,
    },
    #[serde(rename = "peer_joined")]
    PeerJoined { peer: Peer },
    #[serde(rename = "peer_left")]
    PeerLeft { node_id: NodeId },
    #[serde(rename = "endpoint_update")]
    EndpointUpdate { node_id: NodeId, endpoint: Endpoint },
    #[serde(rename = "forward_capable")]
    ForwardCapable { node_id: NodeId, capable: bool },
    #[serde(rename = "punch_go")]
    PunchGo {
        session: String,
        peer: NodeId,
        peer_endpoint: Endpoint,
        start_at: u64,
    },
    #[serde(rename = "error")]
    Error {
        code: String,
        msg: String,
        #[serde(default)]
        diag: Option<Value>,
    },
    #[serde(rename = "pong")]
    Pong { ts: u64 },
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Serialize)]
struct CreateRoomRequest {
    node_id: NodeId,
}

#[derive(Debug, Serialize)]
struct HelloMessage<'a> {
    #[serde(rename = "type")]
    message_type: &'static str,
    node_id: NodeId,
    role: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<&'a str>,
    display_name: &'a str,
}

#[derive(Debug, Serialize)]
struct EndpointMessage<'a> {
    #[serde(rename = "type")]
    message_type: &'static str,
    candidates: &'a [Candidate],
    nat: &'a NatProfile,
}

#[derive(Debug, Serialize)]
struct ForwardCapableMessage {
    #[serde(rename = "type")]
    message_type: &'static str,
    capable: bool,
}

#[derive(Debug, Serialize)]
struct PairRequestMessage {
    #[serde(rename = "type")]
    message_type: &'static str,
    peer: NodeId,
}

#[derive(Debug, Serialize)]
struct PingMessage {
    #[serde(rename = "type")]
    message_type: &'static str,
}

#[derive(Debug, Serialize)]
struct PathReportMessage<'a> {
    #[serde(rename = "type")]
    message_type: &'static str,
    peer: NodeId,
    best: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    via: Option<NodeId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rtt_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a str>,
}

pub struct SignalClient {
    sender: SplitSink<Socket, Message>,
    receiver: SplitStream<Socket>,
}

impl SignalClient {
    pub async fn connect(signal_base: &str, code: &str) -> Result<Self> {
        if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            bail!("room code must contain six digits");
        }
        let url = room_url(signal_base, &format!("rooms/{code}/ws"), true)?;
        let request = websocket_request(&url)?;
        let (socket, _) = connect_async(request)
            .await
            .with_context(|| format!("connect signaling WebSocket at {url}"))?;
        let (sender, receiver) = socket.split();
        Ok(Self { sender, receiver })
    }

    pub async fn hello_host(
        &mut self,
        node_id: NodeId,
        token: &str,
        display_name: &str,
    ) -> Result<()> {
        self.send(&HelloMessage {
            message_type: "hello",
            node_id,
            role: "host",
            token: Some(token),
            display_name,
        })
        .await
    }

    pub async fn hello_guest(&mut self, node_id: NodeId, display_name: &str) -> Result<()> {
        self.send(&HelloMessage {
            message_type: "hello",
            node_id,
            role: "guest",
            token: None,
            display_name,
        })
        .await
    }

    pub async fn endpoint(&mut self, report: &ProbeReport) -> Result<()> {
        self.publish_endpoint(&report.candidates, &report.nat).await
    }

    pub async fn publish_endpoint(
        &mut self,
        candidates: &[Candidate],
        nat: &NatProfile,
    ) -> Result<()> {
        self.send(&EndpointMessage {
            message_type: "endpoint",
            candidates,
            nat,
        })
        .await
    }

    pub async fn forward_capable(&mut self, nat: &NatProfile) -> Result<()> {
        self.send(&ForwardCapableMessage {
            message_type: "forward_capable",
            capable: nat.ip6 || matches!(nat.class, NatClass::Eim | NatClass::None),
        })
        .await
    }

    pub async fn ping(&mut self) -> Result<()> {
        self.send(&PingMessage {
            message_type: "ping",
        })
        .await
    }

    pub async fn pair_request(&mut self, peer: NodeId) -> Result<()> {
        self.send(&PairRequestMessage {
            message_type: "pair_request",
            peer,
        })
        .await
    }

    pub async fn path_report(
        &mut self,
        peer: NodeId,
        best: Option<&str>,
        via: Option<NodeId>,
        rtt_ms: Option<u64>,
        detail: Option<&str>,
    ) -> Result<()> {
        self.send(&PathReportMessage {
            message_type: "path_report",
            peer,
            best,
            via,
            rtt_ms,
            detail,
        })
        .await
    }

    pub async fn next(&mut self) -> Result<ServerMessage> {
        loop {
            let message = self
                .receiver
                .next()
                .await
                .context("signaling WebSocket closed")?
                .context("read signaling message")?;
            match message {
                Message::Text(text) => {
                    return serde_json::from_str(text.as_ref())
                        .with_context(|| format!("decode signaling message: {text}"));
                }
                Message::Ping(payload) => {
                    self.sender
                        .send(Message::Pong(payload))
                        .await
                        .context("send signaling pong")?;
                }
                Message::Close(frame) => {
                    let reason = frame
                        .map(|frame| frame.reason.to_string())
                        .unwrap_or_else(|| "peer closed without a reason".to_owned());
                    bail!("signaling WebSocket closed: {reason}");
                }
                Message::Binary(_) | Message::Pong(_) | Message::Frame(_) => {}
            }
        }
    }

    async fn send(&mut self, value: &impl Serialize) -> Result<()> {
        let message = serde_json::to_string(value).context("encode signaling message")?;
        self.sender
            .send(Message::text(message))
            .await
            .context("send signaling message")
    }
}

/// How the local node identifies itself when it (re)enters the room.
#[derive(Debug, Clone)]
pub enum SignalRole {
    Host { token: String },
    Guest,
}

/// A room membership that survives losing its WebSocket.
///
/// Signaling drops for ordinary reasons — a laptop sleeping, a phone hotspot
/// switching towers, a Worker being recycled — and none of them should cost a
/// room. Established P2P paths never depended on signaling, but until the
/// socket comes back no new guest can be told where to punch, and neither side
/// hears about an address change.
///
/// Reconnecting is not just redialling: the service keeps a member's
/// candidates on the socket itself, so a fresh socket starts blank. The last
/// published endpoint is therefore replayed on every reconnect, and the fresh
/// `welcome` is handed to the caller so it can resynchronise its own view of
/// who is in the room.
pub struct SignalSession {
    base: String,
    code: String,
    role: SignalRole,
    node_id: NodeId,
    display_name: String,
    published: Option<Endpoint>,
    client: Option<SignalClient>,
    /// Heartbeats sent since the last one came back.
    ///
    /// A send into a connection whose other end is gone succeeds for as long as
    /// the kernel will keep retransmitting it — on the order of a quarter of an
    /// hour — so "the socket has not failed" says nothing about whether anyone
    /// is listening. Without an answer to wait for, a host could sit behind a
    /// dead connection while every guest trying to join waited for a pairing
    /// that was never going to be sent.
    unanswered_pings: u32,
    backoff: Duration,
    /// When the next attempt may start, and the attempt itself once it has.
    ///
    /// Both live here rather than inside [`SignalSession::next`] because that
    /// future is dropped and rebuilt constantly: every caller polls it in a
    /// `select!` alongside heartbeats and address checks, and whichever of
    /// those fires first cancels it. A wait and a dial held in the future's own
    /// stack therefore start over every fifteen seconds, and once backoff plus
    /// a dial no longer fits inside that window, the reconnect can never finish
    /// — no error, no log line, just a session that stays offline for as long
    /// as it is left running. A stored deadline is resumed rather than
    /// restarted, and a spawned dial keeps running while nobody is watching it.
    retry_at: Option<Instant>,
    attaching: Option<JoinHandle<Result<(SignalClient, ServerMessage), Reconnect>>>,
    ports: PortDesk,
}

const PORT_QUEUE: usize = 8;

/// Carries port measurements for punches, which have no hold on the session.
struct PortDesk {
    room: PortRoom,
    to_publish: mpsc::Receiver<Endpoint>,
    heard: watch::Sender<HashMap<NodeId, Heard>>,
}

impl Default for PortDesk {
    fn default() -> Self {
        let (publish, to_publish) = mpsc::channel(PORT_QUEUE);
        let (heard, listening) = watch::channel(HashMap::new());
        Self {
            room: PortRoom {
                publish,
                heard: listening,
            },
            to_publish,
            heard,
        }
    }
}

impl PortDesk {
    fn note(&self, peer: NodeId, endpoint: &Endpoint) {
        self.heard.send_modify(|heard| {
            let count = heard.get(&peer).map_or(0, |last| last.count) + 1;
            heard.insert(
                peer,
                Heard {
                    count,
                    at: Instant::now(),
                    candidates: endpoint.candidates.clone(),
                },
            );
        });
    }
}

/// Reconnect delays. The ceiling is well inside the service's ten-minute empty
/// room TTL, so a room that still exists is always reached in time.
const RECONNECT_MIN_BACKOFF: Duration = Duration::from_millis(500);
/// Heartbeats that may go unanswered before the connection counts as gone.
///
/// The room is pinged every thirty idle seconds, so this notices a silently
/// dead connection inside two minutes rather than waiting out the kernel's own
/// retransmission, which takes closer to fifteen.
const MAX_UNANSWERED_PINGS: u32 = 3;
const RECONNECT_MAX_BACKOFF: Duration = Duration::from_secs(30);

enum Reconnect {
    /// Worth trying again: the network, the service, or the room's state.
    Transient(anyhow::Error),
    /// Trying again cannot help: this node will never be let back in.
    Fatal(anyhow::Error),
}

/// Errors that mean this node is not coming back to this room.
fn is_fatal_signal_error(code: &str) -> bool {
    matches!(
        code,
        "bad_code" | "bad_token" | "bad_role" | "bad_node_id" | "session_replaced"
    )
}

impl SignalSession {
    /// Joins the room. The first attempt is not retried: a wrong code or an
    /// unreachable service should be reported now, not hidden behind backoff.
    pub async fn connect(
        base: &str,
        code: &str,
        role: SignalRole,
        node_id: NodeId,
        display_name: &str,
    ) -> Result<(Self, ServerMessage)> {
        let mut session = Self {
            base: base.to_owned(),
            code: code.to_owned(),
            role,
            node_id,
            display_name: display_name.to_owned(),
            published: None,
            unanswered_pings: 0,
            client: None,
            backoff: RECONNECT_MIN_BACKOFF,
            retry_at: None,
            attaching: None,
            ports: PortDesk::default(),
        };
        let welcome = session
            .attach()
            .await
            .map_err(|error| match error {
                Reconnect::Transient(error) | Reconnect::Fatal(error) => error,
            })
            .context("join the signaling room")?;
        Ok((session, welcome))
    }

    /// Returns the next message, reconnecting for as long as it takes.
    ///
    /// The `welcome` of a successful reconnect is returned like any other
    /// message, so callers rebuild room state through the same path they use
    /// on first join.
    pub async fn next(&mut self) -> Result<ServerMessage> {
        loop {
            if self.client.is_none() {
                match self.reattach().await {
                    Ok(welcome) => {
                        tracing::info!(room = %self.code, "signaling reconnected");
                        self.backoff = RECONNECT_MIN_BACKOFF;
                        return Ok(welcome);
                    }
                    Err(Reconnect::Fatal(error)) => return Err(error),
                    Err(Reconnect::Transient(error)) => {
                        self.backoff = (self.backoff * 2).min(RECONNECT_MAX_BACKOFF);
                        tracing::warn!(
                            retry_in = ?self.backoff,
                            "signaling reconnect failed: {error:#}",
                        );
                        continue;
                    }
                }
            }

            let client = self.client.as_mut().expect("a client is attached");
            let received = tokio::select! {
                received = client.next() => received,
                // Not remembered for the next reconnect: a measurement is only
                // good for the punch that is waiting for it.
                Some(endpoint) = self.ports.to_publish.recv() => {
                    let sent = client
                        .publish_endpoint(&endpoint.candidates, &endpoint.nat)
                        .await;
                    self.recover(sent)?;
                    continue;
                }
            };
            if let Ok(ServerMessage::EndpointUpdate { node_id, endpoint }) = &received {
                self.ports.note(*node_id, endpoint);
            }
            match received {
                Ok(ServerMessage::Error { code, msg, diag }) if is_fatal_signal_error(&code) => {
                    return Err(signal_error(&code, &msg, diag.as_ref()));
                }
                // Answered, so the connection carries traffic in both
                // directions. Nothing above this has any use for the message
                // itself.
                Ok(ServerMessage::Pong { .. }) => {
                    self.unanswered_pings = 0;
                    continue;
                }
                Ok(message) => return Ok(message),
                Err(error) => {
                    tracing::warn!("signaling connection lost: {error:#}");
                    self.detach();
                }
            }
        }
    }

    /// What a punch needs to trade port measurements with its peer.
    ///
    /// Works for as long as somebody keeps calling [`SignalSession::next`].
    pub(crate) fn port_room(&self) -> PortRoom {
        self.ports.room.clone()
    }

    /// Publishes candidates and remembers them for the next reconnect.
    pub async fn publish(&mut self, candidates: &[Candidate], nat: &NatProfile) -> Result<()> {
        // The other half of what a peer's log records about a punch. Which
        // public port this machine was on is not otherwise written down
        // anywhere, and two runs of the same pair differing only in that is
        // exactly the comparison a silent failure needs.
        tracing::debug!(
            candidates = %crate::probe::describe_candidates(candidates),
            "telling the room where this machine is",
        );
        self.published = Some(Endpoint {
            candidates: candidates.to_vec(),
            nat: nat.clone(),
        });
        let Some(client) = self.client.as_mut() else {
            return Ok(());
        };
        let result = client
            .publish_endpoint(candidates, nat)
            .await
            .and(client.forward_capable(nat).await);
        self.recover(result)
    }

    pub async fn path_report(
        &mut self,
        peer: NodeId,
        best: Option<&str>,
        via: Option<NodeId>,
        rtt_ms: Option<u64>,
        detail: Option<&str>,
    ) -> Result<()> {
        let Some(client) = self.client.as_mut() else {
            return Ok(());
        };
        let result = client.path_report(peer, best, via, rtt_ms, detail).await;
        self.recover(result)
    }

    /// Sends a heartbeat, and gives up on the connection if they stop coming
    /// back.
    pub async fn ping(&mut self) -> Result<()> {
        let Some(client) = self.client.as_mut() else {
            return Ok(());
        };
        if self.unanswered_pings >= MAX_UNANSWERED_PINGS {
            tracing::warn!(
                sent = self.unanswered_pings,
                "signaling stopped answering; reconnecting",
            );
            self.detach();
            return Ok(());
        }
        self.unanswered_pings += 1;
        let result = client.ping().await;
        self.recover(result)
    }

    /// Asks the service to start a hole punch with another member of the room.
    ///
    /// The service pairs the host with every guest by itself. This is for the
    /// pair it would never think of: a guest that cannot reach the host needs a
    /// connection to a guest that can, so that one can carry its packets.
    /// Unlike the rest, a failure here is returned rather than absorbed.
    /// Everything else this sends is either repeated on a timer or replayed on
    /// reconnect; a pairing is asked for once, by a player who is waiting for
    /// it, and there is nothing that would ever ask again. Its caller has to
    /// know it did not go.
    pub async fn pair_request(&mut self, peer: NodeId) -> Result<()> {
        let Some(client) = self.client.as_mut() else {
            bail!("signaling is offline, so no peer can be paired with");
        };
        let result = client.pair_request(peer).await;
        if result.is_err() {
            self.detach();
        }
        result.context("ask the room to pair with a player who could carry")
    }

    pub fn is_connected(&self) -> bool {
        self.client.is_some()
    }

    /// A send failure means the socket is gone; the next `next` call rebuilds
    /// it, so the caller sees a warning rather than a failed session.
    ///
    /// Only for what is sent again anyway — a heartbeat, a report, an endpoint
    /// that is replayed on reconnect. Anything asked for exactly once has to
    /// report its own failure instead; see [`SignalSession::pair_request`].
    fn recover(&mut self, result: Result<()>) -> Result<()> {
        if let Err(error) = result {
            tracing::warn!("signaling send failed; reconnecting: {error:#}");
            self.detach();
        }
        Ok(())
    }

    fn detach(&mut self) {
        self.client = None;
        self.unanswered_pings = 0;
    }

    /// Hangs up and dials afresh, without waiting for the socket to notice.
    ///
    /// For the caller who knows more than the kernel does: this connection was
    /// dialled from a network that just went away, so everything written into
    /// it lands in a send buffer the far end will never read — and the writes
    /// still succeed. Left to itself, the kernel takes a minute or more to
    /// notice, and that minute falls exactly when it hurts: the address change
    /// that doomed the connection is the news the republish it swallows was
    /// carrying, so every peer keeps probing addresses that no longer exist
    /// while the correction sits in a black hole.
    ///
    /// Any dial already in flight went out over the same dead network, so it
    /// is abandoned too, and the backoff is reset — this is fresh news, not
    /// another failure of the service. [`Self::next`] sees the missing client
    /// and reconnects, replaying the published endpoint as always.
    pub fn redial(&mut self) {
        if let Some(attempt) = self.attaching.take() {
            attempt.abort();
        }
        if self.client.is_some() {
            tracing::info!(room = %self.code, "the network changed; redialling signaling");
        }
        self.detach();
        self.backoff = RECONNECT_MIN_BACKOFF;
        self.retry_at = None;
    }

    /// Tells the room where this machine is, now that there is a room again.
    ///
    /// Read at this moment rather than captured when the reconnect started: a
    /// dial takes as long as it takes, and the network change that broke the
    /// connection is the very thing likely to produce new candidates while it
    /// runs. Replaying what was current when the dial began would publish
    /// addresses already known to be stale, and — because a re-measurement that
    /// finds the same network is not news — nothing would correct them until
    /// the network changed again.
    async fn replay_published(&mut self) -> Result<(), Reconnect> {
        let (Some(client), Some(endpoint)) = (self.client.as_mut(), self.published.as_ref()) else {
            return Ok(());
        };
        client
            .publish_endpoint(&endpoint.candidates, &endpoint.nat)
            .await
            .map_err(Reconnect::Transient)?;
        client
            .forward_capable(&endpoint.nat)
            .await
            .map_err(Reconnect::Transient)
    }

    async fn attach(&mut self) -> Result<ServerMessage, Reconnect> {
        let (client, welcome) = dial(
            self.base.clone(),
            self.code.clone(),
            self.role.clone(),
            self.node_id,
            self.display_name.clone(),
        )
        .await?;
        self.client = Some(client);
        self.replay_published().await?;
        Ok(welcome)
    }

    /// One reconnect attempt, resumed rather than restarted when the caller's
    /// `select!` cancels this future.
    ///
    /// The wait is a deadline the next call arrives back at, and the dial runs
    /// in a task that outlives being dropped. Between them, a cancellation
    /// costs nothing at all: whatever this was waiting for is still waiting, or
    /// still in flight.
    async fn reattach(&mut self) -> Result<ServerMessage, Reconnect> {
        if self.attaching.is_none() {
            let backoff = self.backoff;
            let until = *self
                .retry_at
                .get_or_insert_with(|| Instant::now() + backoff);
            sleep_until(until).await;
            self.retry_at = None;
            self.attaching = Some(tokio::spawn(dial(
                self.base.clone(),
                self.code.clone(),
                self.role.clone(),
                self.node_id,
                self.display_name.clone(),
            )));
        }

        // Held in `self` for the whole await, so a cancellation here leaves the
        // dial running and the next call picks the same one back up.
        let joined = {
            let attaching = self.attaching.as_mut().expect("an attempt is in flight");
            attaching.await
        };
        self.attaching = None;
        match joined {
            Ok(Ok((client, welcome))) => {
                self.client = Some(client);
                self.replay_published().await?;
                Ok(welcome)
            }
            Ok(Err(error)) => Err(error),
            Err(error) => Err(Reconnect::Transient(
                anyhow::Error::new(error).context("rejoin the signaling room"),
            )),
        }
    }
}

impl Drop for SignalSession {
    /// A dial outlives being dropped on purpose, but not the session it was
    /// rejoining for.
    fn drop(&mut self) {
        if let Some(attaching) = self.attaching.take() {
            attaching.abort();
        }
    }
}

/// Opens a socket and re-enters the room.
///
/// Takes what it needs by value so it can be spawned: a reconnect has to be
/// able to finish while nothing is polling it. Publishing is deliberately not
/// part of it — see [`SignalSession::replay_published`].
async fn dial(
    base: String,
    code: String,
    role: SignalRole,
    node_id: NodeId,
    display_name: String,
) -> Result<(SignalClient, ServerMessage), Reconnect> {
    let mut client = SignalClient::connect(&base, &code)
        .await
        .map_err(Reconnect::Transient)?;
    match &role {
        SignalRole::Host { token } => client.hello_host(node_id, token, &display_name).await,
        SignalRole::Guest => client.hello_guest(node_id, &display_name).await,
    }
    .map_err(Reconnect::Transient)?;

    let welcome = loop {
        match client.next().await.map_err(Reconnect::Transient)? {
            message @ ServerMessage::Welcome { .. } => break message,
            ServerMessage::Error { code, msg, diag } => {
                let error = signal_error(&code, &msg, diag.as_ref());
                return Err(if is_fatal_signal_error(&code) {
                    Reconnect::Fatal(error)
                } else {
                    Reconnect::Transient(error)
                });
            }
            _ => {}
        }
    };

    Ok((client, welcome))
}

pub fn signal_error(code: &str, message: &str, diag: Option<&Value>) -> anyhow::Error {
    match diag {
        Some(diag) => anyhow::anyhow!("signaling error {code}: {message}; diagnostics: {diag}"),
        None => anyhow::anyhow!("signaling error {code}: {message}"),
    }
}

pub async fn create_room(signal_base: &str, node_id: NodeId) -> Result<RoomCredentials> {
    let url = room_url(signal_base, "rooms", false)?;
    let response = Client::builder()
        .user_agent(PEARL_USER_AGENT)
        .build()
        .context("build signaling HTTP client")?
        .post(url.clone())
        .json(&CreateRoomRequest { node_id })
        .send()
        .await
        .with_context(|| format!("create room at {url}"))?;
    let status = response.status();
    if status != StatusCode::CREATED {
        let challenged = response
            .headers()
            .get("cf-mitigated")
            .and_then(|value| value.to_str().ok())
            == Some("challenge");
        let ray = response
            .headers()
            .get("cf-ray")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("unknown")
            .to_owned();
        if challenged {
            bail!(
                "Cloudflare challenged the signaling API ({status}, ray {ray}); exempt this signaling hostname from interactive challenges"
            );
        }
        let body = response.text().await.unwrap_or_default();
        bail!("signal service returned {status}: {}", body_preview(&body));
    }
    response.json().await.context("decode room credentials")
}

fn body_preview(body: &str) -> String {
    const LIMIT: usize = 512;
    let mut preview = body.chars().take(LIMIT).collect::<String>();
    if body.chars().count() > LIMIT {
        preview.push('…');
    }
    preview
}

fn websocket_request(url: &Url) -> Result<tokio_tungstenite::tungstenite::http::Request<()>> {
    let mut request = url
        .as_str()
        .into_client_request()
        .context("build signaling WebSocket request")?;
    request.headers_mut().insert(
        USER_AGENT,
        PEARL_USER_AGENT
            .parse()
            .context("encode signaling User-Agent")?,
    );
    Ok(request)
}

fn room_url(signal_base: &str, path: &str, websocket: bool) -> Result<Url> {
    let mut base = Url::parse(signal_base).context("parse signal service URL")?;
    let scheme = match (websocket, base.scheme()) {
        (true, "http") => "ws",
        (true, "https") => "wss",
        (false, "http" | "https") => base.scheme(),
        _ => bail!("signal service URL must use http or https"),
    }
    .to_owned();
    base.set_scheme(&scheme)
        .map_err(|_| anyhow::anyhow!("set signal service URL scheme"))?;
    if !base.path().ends_with('/') {
        let mut base_path = base.path().to_owned();
        base_path.push('/');
        base.set_path(&base_path);
    }
    base.join(path).context("construct signal service URL")
}

pub fn identity_path_for_display(path: Option<&Path>) -> String {
    path.map(|path| path.display().to_string())
        .unwrap_or_else(|| "platform configuration directory".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_http_and_websocket_room_urls() {
        assert_eq!(
            room_url("http://127.0.0.1:8787", "rooms", false)
                .unwrap()
                .as_str(),
            "http://127.0.0.1:8787/rooms"
        );
        assert_eq!(
            room_url("https://signal.example/api", "rooms/123456/ws", true)
                .unwrap()
                .as_str(),
            "wss://signal.example/api/rooms/123456/ws"
        );
    }

    #[test]
    fn websocket_handshake_identifies_pearl() {
        let url = room_url("https://signal.example", "rooms/123456/ws", true).unwrap();
        let request = websocket_request(&url).unwrap();
        assert_eq!(request.headers()[USER_AGENT], PEARL_USER_AGENT);
    }

    #[test]
    fn decodes_a_punch_command() {
        let host = crate::identity::Identity::generate().unwrap();
        let message = format!(
            r#"{{"type":"punch_go","session":"s-0102030405060708","peer":"{}","peer_endpoint":{{"candidates":[{{"kind":"lan","addr":"127.0.0.1:41641"}}],"nat":{{"class":"unknown","ip6":false,"udp_blocked":false}}}},"start_at":42}}"#,
            host.node_id()
        );
        let decoded: ServerMessage = serde_json::from_str(&message).unwrap();
        assert!(matches!(
            decoded,
            ServerMessage::PunchGo { start_at: 42, .. }
        ));
    }

    /// Retrying a room that will never take this node back is a livelock, and
    /// giving up on one that is merely busy loses a session that would have
    /// recovered on its own.
    #[test]
    fn separates_hopeless_signaling_errors_from_temporary_ones() {
        for code in ["bad_code", "bad_token", "bad_role", "session_replaced"] {
            assert!(is_fatal_signal_error(code), "{code} cannot be retried");
        }
        for code in [
            "host_unavailable",
            "room_full",
            "rate_limited",
            "duplicate_node",
        ] {
            assert!(!is_fatal_signal_error(code), "{code} is worth retrying");
        }
    }

    /// A network change dooms the connection before the kernel notices, and
    /// any backoff accumulated against the old network is not owed by the new
    /// one. A redial must drop both, so the next poll dials immediately.
    #[tokio::test(start_paused = true)]
    async fn a_redial_hangs_up_and_forgets_the_backoff() {
        let identity = crate::identity::Identity::generate().unwrap();
        let mut session = SignalSession {
            base: "http://127.0.0.1:9".to_owned(),
            code: "977819".to_owned(),
            role: SignalRole::Guest,
            node_id: identity.node_id(),
            display_name: "test".to_owned(),
            published: None,
            unanswered_pings: 0,
            client: None,
            backoff: RECONNECT_MAX_BACKOFF,
            retry_at: Some(Instant::now() + RECONNECT_MAX_BACKOFF),
            attaching: None,
            ports: PortDesk::default(),
        };

        session.redial();
        assert!(session.client.is_none());
        assert_eq!(session.backoff, RECONNECT_MIN_BACKOFF);
        assert_eq!(session.retry_at, None, "the old network's wait was kept");

        // The next poll starts a fresh dial at once: it fails against the
        // closed port well inside the backoff it would otherwise have waited.
        assert!(
            tokio::time::timeout(Duration::from_secs(1), session.next())
                .await
                .is_err()
        );
        assert!(
            session.backoff > RECONNECT_MIN_BACKOFF,
            "the dial never ran"
        );
    }

    #[test]
    fn reconnect_backoff_stays_inside_the_empty_room_lifetime() {
        // Ten minutes is the service's empty-room TTL; a ceiling anywhere near
        // it would let a room expire while the only member sat waiting.
        assert!(RECONNECT_MAX_BACKOFF < Duration::from_secs(60));
        assert!(RECONNECT_MIN_BACKOFF < RECONNECT_MAX_BACKOFF);
    }

    /// Every caller polls `next` in a `select!` beside heartbeats and address
    /// checks, so it is cancelled every few seconds for the whole life of a
    /// session. A wait rebuilt on each call is a room that can never be
    /// rejoined once the backoff outgrows the gap between cancellations: the
    /// attempt is dropped before it starts, forever, without so much as a log
    /// line. Field logs have half an hour of exactly that.
    #[tokio::test(start_paused = true)]
    async fn a_cancelled_reconnect_resumes_its_wait_rather_than_starting_over() {
        let identity = crate::identity::Identity::generate().unwrap();
        let mut session = SignalSession {
            // Refused rather than routed, so an attempt that does start fails
            // on its own without a timer.
            base: "http://127.0.0.1:9".to_owned(),
            code: "977819".to_owned(),
            role: SignalRole::Guest,
            node_id: identity.node_id(),
            display_name: "test".to_owned(),
            published: None,
            unanswered_pings: 0,
            client: None,
            backoff: Duration::from_secs(16),
            retry_at: None,
            attaching: None,
            ports: PortDesk::default(),
        };

        let cancel = Duration::from_millis(50);
        assert!(tokio::time::timeout(cancel, session.next()).await.is_err());
        let deadline = session.retry_at.expect("the reconnect is waiting");
        for _ in 0..20 {
            assert!(tokio::time::timeout(cancel, session.next()).await.is_err());
            assert_eq!(
                session.retry_at,
                Some(deadline),
                "the wait moved, so it restarted rather than resumed",
            );
        }
        assert_eq!(session.backoff, Duration::from_secs(16));

        // Past the deadline the attempt runs, fails against a closed port, and
        // the next wait is longer than the one that just ran out.
        tokio::time::sleep_until(deadline + Duration::from_millis(1)).await;
        assert!(
            tokio::time::timeout(Duration::from_secs(1), session.next())
                .await
                .is_err()
        );
        assert!(
            session.backoff > Duration::from_secs(16),
            "the attempt never ran",
        );
    }

    #[test]
    fn limits_signal_error_body_preview() {
        let preview = body_preview(&"x".repeat(600));
        assert_eq!(preview.chars().count(), 513);
        assert!(preview.ends_with('…'));
    }
}
