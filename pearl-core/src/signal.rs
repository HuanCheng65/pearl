use std::path::Path;
use std::time::Duration;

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
    backoff: Duration,
}

/// Reconnect delays. The ceiling is well inside the service's ten-minute empty
/// room TTL, so a room that still exists is always reached in time.
const RECONNECT_MIN_BACKOFF: Duration = Duration::from_millis(500);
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
            client: None,
            backoff: RECONNECT_MIN_BACKOFF,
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
                tokio::time::sleep(self.backoff).await;
                match self.attach().await {
                    Ok(welcome) => {
                        tracing::info!(room = %self.code, "signaling reconnected");
                        self.backoff = RECONNECT_MIN_BACKOFF;
                        return Ok(welcome);
                    }
                    Err(Reconnect::Fatal(error)) => return Err(error),
                    Err(Reconnect::Transient(error)) => {
                        tracing::warn!(
                            retry_in = ?self.backoff,
                            "signaling reconnect failed: {error:#}",
                        );
                        self.backoff = (self.backoff * 2).min(RECONNECT_MAX_BACKOFF);
                        continue;
                    }
                }
            }

            let client = self.client.as_mut().expect("a client is attached");
            match client.next().await {
                Ok(ServerMessage::Error { code, msg, diag }) if is_fatal_signal_error(&code) => {
                    return Err(signal_error(&code, &msg, diag.as_ref()));
                }
                Ok(message) => return Ok(message),
                Err(error) => {
                    tracing::warn!("signaling connection lost: {error:#}");
                    self.detach();
                }
            }
        }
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

    pub async fn ping(&mut self) -> Result<()> {
        let Some(client) = self.client.as_mut() else {
            return Ok(());
        };
        let result = client.ping().await;
        self.recover(result)
    }

    /// Asks the service to start a hole punch with another member of the room.
    ///
    /// The service pairs the host with every guest by itself. This is for the
    /// pair it would never think of: a guest that cannot reach the host needs a
    /// connection to a guest that can, so that one can carry its packets.
    pub async fn pair_request(&mut self, peer: NodeId) -> Result<()> {
        let Some(client) = self.client.as_mut() else {
            bail!("signaling is offline, so no peer can be paired with");
        };
        let result = client.pair_request(peer).await;
        self.recover(result)
    }

    pub fn is_connected(&self) -> bool {
        self.client.is_some()
    }

    /// A send failure means the socket is gone; the next `next` call rebuilds
    /// it, so the caller sees a warning rather than a failed session.
    fn recover(&mut self, result: Result<()>) -> Result<()> {
        if let Err(error) = result {
            tracing::warn!("signaling send failed; reconnecting: {error:#}");
            self.detach();
        }
        Ok(())
    }

    fn detach(&mut self) {
        self.client = None;
    }

    async fn attach(&mut self) -> Result<ServerMessage, Reconnect> {
        let mut client = SignalClient::connect(&self.base, &self.code)
            .await
            .map_err(Reconnect::Transient)?;
        match &self.role {
            SignalRole::Host { token } => {
                client
                    .hello_host(self.node_id, token, &self.display_name)
                    .await
            }
            SignalRole::Guest => client.hello_guest(self.node_id, &self.display_name).await,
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

        if let Some(endpoint) = self.published.clone() {
            client
                .publish_endpoint(&endpoint.candidates, &endpoint.nat)
                .await
                .map_err(Reconnect::Transient)?;
            client
                .forward_capable(&endpoint.nat)
                .await
                .map_err(Reconnect::Transient)?;
        }
        self.client = Some(client);
        Ok(welcome)
    }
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

    #[test]
    fn reconnect_backoff_stays_inside_the_empty_room_lifetime() {
        // Ten minutes is the service's empty-room TTL; a ceiling anywhere near
        // it would let a room expire while the only member sat waiting.
        assert!(RECONNECT_MAX_BACKOFF < Duration::from_secs(60));
        assert!(RECONNECT_MIN_BACKOFF < RECONNECT_MAX_BACKOFF);
    }

    #[test]
    fn limits_signal_error_body_preview() {
        let preview = body_preview(&"x".repeat(600));
        assert_eq!(preview.chars().count(), 513);
        assert!(preview.ends_with('…'));
    }
}
