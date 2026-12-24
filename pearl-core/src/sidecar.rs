//! The control interface a launcher drives Pearl through (DESIGN §8).
//!
//! Requests and events are newline-delimited JSON, one object per line, over
//! either the process's own pipes or a loopback TCP socket. Both carry the
//! same protocol; they differ only in who is allowed to speak it.
//!
//! Over pipes, the launcher spawned the process and holds the only handles, so
//! possession is the authorisation. A loopback socket is different: every
//! program on the machine can reach it, so the first line of a TCP session must
//! present the local token, and nothing else is answered until it does. The
//! token is a file only the user can read — it is what stops one browser tab
//! from opening a friend's world to the internet.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use data_encoding::HEXLOWER;
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, broadcast};

use crate::identity::NodeId;
use crate::invite::Invite;
use crate::punch::PathKind;
use crate::session::{
    self, HostOptions, JoinOptions, MinecraftSource, SessionEvent, SessionOptions,
};

const TOKEN_BYTES: usize = 32;
/// Enough that a launcher which reconnects mid-session still sees the recent
/// history, small enough that a launcher which never reads cannot grow it.
const EVENT_BACKLOG: usize = 64;
const EVENT_REPLAY: usize = 32;
/// How long a launcher's stop waits for the session to say goodbye to its
/// peers. Comfortably past the session's own bound on that, so a session that
/// finishes normally is never cut short here.
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// Reads the local control token, creating it on first use.
///
/// The token exists so that reaching the loopback port is not by itself
/// permission to use it. It is written with owner-only permissions for the
/// same reason the identity key is.
pub fn local_token(path: Option<&Path>) -> Result<String> {
    let path = match path {
        Some(path) => path.to_path_buf(),
        None => default_token_path()?,
    };
    match fs::read_to_string(&path) {
        Ok(token) if !token.trim().is_empty() => return Ok(token.trim().to_owned()),
        Ok(_) => bail!("the control token at {} is empty", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    }

    let token = HEXLOWER.encode(&rand::random::<[u8; TOKEN_BYTES]>());
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(&path) {
        Ok(mut file) => {
            file.write_all(token.as_bytes())
                .with_context(|| format!("write {}", path.display()))?;
            file.sync_all()
                .with_context(|| format!("sync {}", path.display()))?;
            Ok(token)
        }
        // Two processes started at once; whoever won wrote a usable token.
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            Ok(fs::read_to_string(&path)
                .with_context(|| format!("read {}", path.display()))?
                .trim()
                .to_owned())
        }
        Err(error) => Err(error).with_context(|| format!("create {}", path.display())),
    }
}

pub fn default_token_path() -> Result<PathBuf> {
    let project = ProjectDirs::from("dev", "pearl", "Pearl")
        .context("platform does not provide a configuration directory")?;
    Ok(project.config_dir().join("control-token"))
}

#[derive(Debug, Deserialize)]
struct Request {
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct Response {
    id: Option<Value>,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct HostParams {
    #[serde(default)]
    mc_port: Option<u16>,
    #[serde(default)]
    mc_log: Option<PathBuf>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JoinParams {
    /// The twelve digits, in any of the shapes a person might send them.
    invite: String,
    #[serde(default)]
    local_port: u16,
    #[serde(default)]
    name: Option<String>,
}

/// What the sidecar is doing, and what it has told the launcher so far.
struct State {
    running: Option<Running>,
    /// The last events, replayed to a launcher that attaches mid-session so it
    /// can rebuild its display without asking for a separate snapshot.
    history: VecDeque<Value>,
    events: broadcast::Sender<Value>,
}

struct Running {
    kind: &'static str,
    task: tokio::task::JoinHandle<()>,
    /// Asking beats aborting: a session that is asked to stop tells its peers
    /// why before it goes, so a guest sees the room close instead of a world
    /// that quietly stopped answering.
    stop: session::StopHandle,
}

impl Running {
    /// Stops the session, waiting for it to say goodbye to its peers.
    ///
    /// Falls back to aborting, because a stop that hangs must not leave the
    /// launcher unable to start anything else.
    async fn stop(self) {
        self.stop.stop();
        if tokio::time::timeout(STOP_TIMEOUT, self.task).await.is_err() {
            tracing::warn!(kind = self.kind, "a session did not stop in time");
        }
    }
}

/// A Pearl process a launcher can drive.
pub struct Sidecar {
    defaults: SessionOptions,
    state: Arc<Mutex<State>>,
}

impl Sidecar {
    pub fn new(defaults: SessionOptions) -> Arc<Self> {
        let (events, _) = broadcast::channel(EVENT_BACKLOG);
        Arc::new(Self {
            defaults,
            state: Arc::new(Mutex::new(State {
                running: None,
                history: VecDeque::new(),
                events,
            })),
        })
    }

    /// Serves one launcher over a pair of pipes.
    pub async fn serve_stdio(self: &Arc<Self>) -> Result<()> {
        let input = BufReader::new(tokio::io::stdin());
        // The pipes were handed to this process by whoever spawned it, so
        // holding them is already the authorisation a token would prove.
        self.serve(input, tokio::io::stdout(), None).await
    }

    /// Serves launchers over loopback, each of which must present `token`.
    pub async fn serve_tcp(
        self: &Arc<Self>,
        address: SocketAddr,
        token: String,
    ) -> Result<TcpBound> {
        if !address.ip().is_loopback() {
            bail!("the control interface only listens on loopback, not {address}");
        }
        let listener = TcpListener::bind(address)
            .await
            .with_context(|| format!("bind the control interface at {address}"))?;
        let local_addr = listener
            .local_addr()
            .context("read the control interface address")?;
        let sidecar = self.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, peer)) = listener.accept().await else {
                    return;
                };
                let sidecar = sidecar.clone();
                let token = token.clone();
                tokio::spawn(async move {
                    if let Err(error) = sidecar.serve_stream(stream, token).await {
                        tracing::debug!(%peer, "control session ended: {error:#}");
                    }
                });
            }
        });
        Ok(TcpBound { local_addr, task })
    }

    async fn serve_stream(self: &Arc<Self>, stream: TcpStream, token: String) -> Result<()> {
        let (read, write) = stream.into_split();
        self.serve(BufReader::new(read), write, Some(token)).await
    }

    async fn serve<R, W>(
        self: &Arc<Self>,
        mut input: BufReader<R>,
        output: W,
        token: Option<String>,
    ) -> Result<()>
    where
        R: tokio::io::AsyncRead + Unpin,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let output = Arc::new(Mutex::new(output));
        let mut authenticated = token.is_none();

        // Events are pushed as they happen, not polled for.
        let (mut receiver, replay) = {
            let state = self.state.lock().await;
            (
                state.events.subscribe(),
                state.history.iter().cloned().collect::<Vec<_>>(),
            )
        };
        if authenticated {
            for event in replay {
                write_line(&output, &event).await?;
            }
        }
        let pump = {
            let output = output.clone();
            tokio::spawn(async move {
                while let Ok(event) = receiver.recv().await {
                    if write_line(&output, &event).await.is_err() {
                        return;
                    }
                }
            })
        };

        let mut line = String::new();
        loop {
            line.clear();
            if input.read_line(&mut line).await.context("read a request")? == 0 {
                break;
            }
            if line.trim().is_empty() {
                continue;
            }
            let request: Request = match serde_json::from_str(&line) {
                Ok(request) => request,
                Err(error) => {
                    write_line(&output, &Response::failed(None, format!("{error}"))).await?;
                    continue;
                }
            };

            if !authenticated {
                // Nothing but the token is answered, and the reply says only
                // whether it matched — enumerating methods would be a way to
                // learn what a session is doing without being allowed to.
                if request.method == "authenticate"
                    && token.as_deref() == request.params.get("token").and_then(Value::as_str)
                {
                    authenticated = true;
                    write_line(&output, &Response::ok(request.id, json!({}))).await?;
                    let history = self.state.lock().await.history.clone();
                    for event in history {
                        write_line(&output, &event).await?;
                    }
                } else {
                    write_line(
                        &output,
                        &Response::failed(request.id, "authenticate with the local token first"),
                    )
                    .await?;
                }
                continue;
            }

            let response = self.dispatch(request).await;
            write_line(&output, &response).await?;
        }
        pump.abort();
        Ok(())
    }

    async fn dispatch(self: &Arc<Self>, request: Request) -> Response {
        let id = request.id.clone();
        match self.handle(&request.method, request.params).await {
            Ok(result) => Response::ok(id, result),
            Err(error) => Response::failed(id, format!("{error:#}")),
        }
    }

    async fn handle(self: &Arc<Self>, method: &str, params: Value) -> Result<Value> {
        match method {
            "status" => {
                let state = self.state.lock().await;
                Ok(json!({
                    "running": state.running.as_ref().map(|running| running.kind),
                }))
            }
            "host_start" => {
                let params: HostParams =
                    serde_json::from_value(params).context("read host_start parameters")?;
                let minecraft = match (params.mc_port, params.mc_log) {
                    (Some(port), _) => MinecraftSource::Port(port),
                    (None, Some(path)) => MinecraftSource::Log(path),
                    // A launcher that knows where the game is can say so;
                    // one driving a game it did not start need not, because
                    // the game announces the world itself.
                    (None, None) => MinecraftSource::Discovered,
                };
                let mut session = self.defaults.clone();
                if let Some(name) = params.name {
                    session.display_name = name;
                }
                let options = HostOptions {
                    session,
                    minecraft,
                    // A launcher that wants a fixed port passes `mc_port`; the
                    // sidecar offers no mid-session naming yet.
                    shared_port: None,
                };
                self.start("host", |stop, emit| session::run_host(options, stop, emit))
                    .await
            }
            "join" => {
                let params: JoinParams =
                    serde_json::from_value(params).context("read join parameters")?;
                let invite: Invite = params.invite.parse().context("read the invitation")?;
                let mut session = self.defaults.clone();
                if let Some(name) = params.name {
                    session.display_name = name;
                }
                let options = JoinOptions {
                    session,
                    invite,
                    local_port: params.local_port,
                };
                self.start("join", |stop, emit| session::run_join(options, stop, emit))
                    .await
            }
            "host_stop" | "leave" => {
                // Taken out from under the lock: stopping waits for the
                // session's goodbye, and holding the lock across that would
                // block every status call the launcher makes meanwhile.
                let running = self.state.lock().await.running.take();
                match running {
                    Some(running) => {
                        let kind = running.kind;
                        running.stop().await;
                        Ok(json!({ "stopped": kind }))
                    }
                    None => Ok(json!({ "stopped": Value::Null })),
                }
            }
            other => bail!("unknown method {other}"),
        }
    }

    /// Starts a session, replacing whatever was running.
    async fn start<F, S>(self: &Arc<Self>, kind: &'static str, build: F) -> Result<Value>
    where
        F: FnOnce(session::StopSignal, Box<dyn FnMut(SessionEvent) + Send>) -> S,
        S: Future<Output = Result<()>> + Send + 'static,
    {
        if let Some(running) = self.state.lock().await.running.take() {
            running.stop().await;
        }
        let mut state = self.state.lock().await;
        // A new session's events describe a different room, so what came
        // before would only confuse a launcher that attaches later.
        state.history.clear();

        let sidecar = self.clone();
        let emitter = self.clone();
        let (stop, signal) = session::stop_channel();
        let session = build(
            signal,
            Box::new(move |event| {
                emitter.publish(session_event_json(&event));
            }),
        );
        let task = tokio::spawn(async move {
            let detail = match session.await {
                Ok(()) => None,
                Err(error) => {
                    sidecar.publish(json!({
                        "event": "error",
                        "code": "session_failed",
                        "detail": format!("{error:#}"),
                    }));
                    Some(format!("{error:#}"))
                }
            };
            // Said on every completion, clean or not: "the session is over"
            // is a state a launcher has to show, and a session that ends
            // without failing — the host closed the room — otherwise ends in
            // silence, with the display still promising a tunnel that no
            // longer exists.
            sidecar.publish(json!({ "event": "ended", "detail": detail }));
        });
        state.running = Some(Running { kind, task, stop });
        Ok(json!({ "started": kind }))
    }

    /// Records an event and hands it to every attached launcher.
    fn publish(&self, event: Value) {
        // Called from session callbacks, which are not async, so the history
        // is updated on a task rather than awaited here.
        let state = self.state.clone();
        tokio::spawn(async move {
            let mut state = state.lock().await;
            state.history.push_back(event.clone());
            while state.history.len() > EVENT_REPLAY {
                state.history.pop_front();
            }
            let _ = state.events.send(event);
        });
    }
}

use std::future::Future;

/// A running loopback control interface.
#[derive(Debug)]
pub struct TcpBound {
    pub local_addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl TcpBound {
    /// Runs until the listener stops.
    pub async fn wait(self) {
        let _ = self.task.await;
    }
}

impl Response {
    fn ok(id: Option<Value>, result: Value) -> Self {
        Self {
            id,
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    fn failed(id: Option<Value>, error: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            result: None,
            error: Some(error.into()),
        }
    }
}

async fn write_line<W, T>(output: &Arc<Mutex<W>>, value: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let mut line = serde_json::to_string(value).context("encode a control message")?;
    line.push('\n');
    let mut output = output.lock().await;
    output
        .write_all(line.as_bytes())
        .await
        .context("write a control message")?;
    output.flush().await.context("flush a control message")
}

/// Translates a session event into the launcher-facing shape from DESIGN §8.
///
/// Public because Pearl's own interface speaks it too. That UI links the
/// library directly and has no need of the JSON-RPC framing around this, but
/// having it use the same vocabulary is what keeps the vocabulary honest: a
/// field that goes wrong here goes wrong somewhere somebody looks every day,
/// rather than in a protocol only other people's launchers exercise.
pub fn session_event_json(event: &SessionEvent) -> Value {
    match event {
        SessionEvent::IdentityReady { node_id } => json!({
            "event": "identity", "node_id": node_id.to_string(),
        }),
        SessionEvent::NetworkReady {
            listen_addr,
            nat,
            port_taken,
            forwarded,
        } => json!({
            "event": "network",
            "listen_addr": listen_addr.to_string(),
            "nat": nat,
            // Null whenever the preferred port was free, which is the normal
            // case. A launcher shows this to explain why a port forward the
            // player set up is not being used.
            "port_taken": port_taken,
            // Whether the router forwarded a port of its own accord, which
            // decides whether peers can reach this machine without guessing.
            "forwarded": forwarded,
        }),
        SessionEvent::PeerNamed { peer, name } => json!({
            "event": "peer_named", "peer": peer.to_string(), "name": name,
        }),
        // About the room, not about a connection: a launcher that draws a
        // player list wants this, and one that draws connections does not.
        SessionEvent::PeerLeftRoom { peer } => json!({
            "event": "peer_left_room", "peer": peer.to_string(),
        }),
        // A launcher can show the same waiting a terminal does, rather than a
        // spinner over twenty seconds of nothing.
        SessionEvent::PunchProgress { peer, stage } => json!({
            "event": "punch_progress",
            "peer": peer.to_string(),
            "stage": match stage {
                crate::punch::PunchStage::Direct { .. } => "direct",
                crate::punch::PunchStage::Mappings { .. } => "mappings",
                crate::punch::PunchStage::Guessing { .. } => "guessing",
                crate::punch::PunchStage::Waiting => "waiting",
            },
            "done": match stage {
                crate::punch::PunchStage::Guessing { done, .. } => Some(*done),
                _ => None,
            },
            // What the stage is counting towards: guesses to make, addresses
            // to probe, or mappings held open.
            "total": match stage {
                crate::punch::PunchStage::Guessing { total, .. } => Some(*total),
                crate::punch::PunchStage::Direct { candidates } => Some(*candidates as u64),
                crate::punch::PunchStage::Mappings { open } => Some(*open as u64),
                crate::punch::PunchStage::Waiting => None,
            },
        }),
        SessionEvent::RoomCreated { code, invite } => json!({
            "event": "room_created",
            "code": code,
            "invite": invite.to_string(),
            "spoken": invite.spoken(),
        }),
        SessionEvent::WaitingForPeer => json!({ "event": "waiting" }),
        SessionEvent::Punching { peer, session } => peer_state(
            peer,
            "connecting",
            json!({
                "session": session,
            }),
        ),
        SessionEvent::PathReady { peer, path, rtt } => peer_state(
            peer,
            path_state(*path),
            json!({
                "rtt_ms": rtt.as_millis().min(u128::from(u64::MAX)) as u64,
            }),
        ),
        SessionEvent::PathFailed { peer, detail } => {
            peer_state(peer, "failed", json!({ "detail": detail }))
        }
        SessionEvent::WaitingForCarrier { peer } => {
            peer_state(peer, "waiting_for_carrier", json!({}))
        }
        SessionEvent::PathChanged {
            peer,
            from,
            to,
            rtt,
        } => peer_state(
            peer,
            path_state(*to),
            json!({
                "from": path_state(*from),
                "rtt_ms": rtt.as_millis().min(u128::from(u64::MAX)) as u64,
            }),
        ),
        SessionEvent::PathLost { peer } => peer_state(peer, "path_lost", json!({})),
        SessionEvent::RelayedPath { peer, carrier } => {
            peer_state(peer, "via", json!({ "via": carrier.to_string() }))
        }
        SessionEvent::Forwarding {
            peers,
            rate_kbps,
            total_mb,
        } => json!({
            "event": "forwarding",
            "for": peers.iter().map(NodeId::to_string).collect::<Vec<_>>(),
            "rate_kbps": rate_kbps,
            "total_mb": total_mb,
        }),
        SessionEvent::PathSwitchCost {
            peer,
            from,
            to,
            lost_packets,
            congestion_events,
            rtt_before,
            rtt_after,
        } => json!({
            "event": "path_switch_cost",
            "node_id": peer.to_string(),
            "from": path_state(*from),
            "to": path_state(*to),
            // The two kinds of switch would need opposite treatments, so they
            // are never to be averaged together.
            "across_classes": from.crosses_classes(*to),
            "lost_packets": lost_packets,
            "congestion_events": congestion_events,
            "rtt_before_ms": rtt_before.as_millis().min(u128::from(u64::MAX)) as u64,
            "rtt_after_ms": rtt_after.as_millis().min(u128::from(u64::MAX)) as u64,
        }),
        SessionEvent::Connected { peer } => peer_state(peer, "connected", json!({})),
        SessionEvent::Disconnected { peer, detail } => {
            peer_state(peer, "disconnected", json!({ "detail": detail }))
        }
        SessionEvent::RoomLocked { wrong_passwords } => json!({
            "event": "error",
            "code": "room_locked",
            "wrong_passwords": wrong_passwords,
        }),
        SessionEvent::SignalOnline => json!({ "event": "signal", "connected": true }),
        SessionEvent::SignalOffline { detail } => json!({
            "event": "signal", "connected": false, "detail": detail,
        }),
        SessionEvent::GuestProxyReady { local_addr } => json!({
            "event": "lan_ready", "local_port": local_addr.port(),
        }),
        SessionEvent::WatchingGameLog { path } => json!({
            "event": "watching_log", "path": path.display().to_string(),
        }),
        SessionEvent::WatchingForLanWorld => json!({
            "event": "watching_lan",
        }),
        SessionEvent::FoundLanWorld { motd, address } => json!({
            "event": "lan_world", "motd": motd, "address": address.to_string(),
        }),
        SessionEvent::SharingPort { port } => json!({
            "event": "sharing_port", "port": port,
        }),
        SessionEvent::AnnouncedToLan { motd } => json!({
            "event": "lan_announced", "motd": motd,
        }),
    }
}

fn peer_state(peer: &NodeId, state: &str, extra: Value) -> Value {
    let mut event = json!({
        "event": "peer_state",
        "node_id": peer.to_string(),
        "state": state,
    });
    if let (Some(object), Some(extra)) = (event.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            if !value.is_null() {
                object.insert(key.clone(), value.clone());
            }
        }
    }
    event
}

fn path_state(path: PathKind) -> &'static str {
    match path {
        PathKind::Lan => "lan",
        PathKind::DirectIpv6 => "direct_ip6",
        PathKind::Mapped => "mapped",
        PathKind::Punched => "punched",
        PathKind::Via => "via",
    }
}

/// How long a launcher's request may take before the caller gives up. Exposed
/// so tests and launchers agree on what "unresponsive" means.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::AsyncBufReadExt;

    fn defaults() -> SessionOptions {
        SessionOptions {
            signal_base: "http://127.0.0.1:8787".to_owned(),
            identity_path: None,
            display_name: "Tester".to_owned(),
            probe: crate::probe::ProbeOptions::default(),
            relay_only: false,
        }
    }

    async fn connected() -> (
        Arc<Sidecar>,
        BufReader<tokio::net::tcp::OwnedReadHalf>,
        tokio::net::tcp::OwnedWriteHalf,
        String,
    ) {
        let sidecar = Sidecar::new(defaults());
        let token = "0123456789abcdef".to_owned();
        let bound = sidecar
            .serve_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), token.clone())
            .await
            .unwrap();
        let stream = TcpStream::connect(bound.local_addr).await.unwrap();
        let (read, write) = stream.into_split();
        (sidecar, BufReader::new(read), write, token)
    }

    async fn call(write: &mut tokio::net::tcp::OwnedWriteHalf, line: &str) {
        write.write_all(line.as_bytes()).await.unwrap();
        write.write_all(b"\n").await.unwrap();
        write.flush().await.unwrap();
    }

    async fn next(read: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> Value {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(5), read.read_line(&mut line))
            .await
            .expect("the sidecar answers")
            .unwrap();
        serde_json::from_str(&line).unwrap()
    }

    /// Reaching the loopback port must not be the same as being allowed to use
    /// it: any program on the machine can open that socket.
    #[tokio::test]
    async fn loopback_callers_must_present_the_token() {
        let (_sidecar, mut read, mut write, token) = connected().await;

        call(&mut write, r#"{"id":1,"method":"status"}"#).await;
        let denied = next(&mut read).await;
        assert_eq!(denied["ok"], false);
        assert!(denied["error"].as_str().unwrap().contains("token"));

        call(
            &mut write,
            r#"{"id":2,"method":"authenticate","params":{"token":"wrong"}}"#,
        )
        .await;
        assert_eq!(next(&mut read).await["ok"], false);

        call(
            &mut write,
            &format!(r#"{{"id":3,"method":"authenticate","params":{{"token":"{token}"}}}}"#),
        )
        .await;
        assert_eq!(next(&mut read).await["ok"], true);

        call(&mut write, r#"{"id":4,"method":"status"}"#).await;
        let status = next(&mut read).await;
        assert_eq!(status["ok"], true);
        assert_eq!(status["result"]["running"], Value::Null);
    }

    #[tokio::test]
    async fn refuses_to_listen_anywhere_but_loopback() {
        let sidecar = Sidecar::new(defaults());
        let error = sidecar
            .serve_tcp(
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                "token".to_owned(),
            )
            .await
            .expect_err("a control interface on every interface is a remote shell");
        assert!(error.to_string().contains("loopback"));
    }

    #[tokio::test]
    async fn reports_unknown_methods_without_dropping_the_session() {
        let (_sidecar, mut read, mut write, token) = connected().await;
        call(
            &mut write,
            &format!(r#"{{"id":1,"method":"authenticate","params":{{"token":"{token}"}}}}"#),
        )
        .await;
        assert_eq!(next(&mut read).await["ok"], true);

        call(&mut write, r#"{"id":2,"method":"launch_missiles"}"#).await;
        let denied = next(&mut read).await;
        assert_eq!(denied["ok"], false);
        assert!(
            denied["error"]
                .as_str()
                .unwrap()
                .contains("launch_missiles")
        );

        // Malformed input is answered too, rather than closing the pipe.
        call(&mut write, "not json").await;
        assert_eq!(next(&mut read).await["ok"], false);

        call(&mut write, r#"{"id":3,"method":"status"}"#).await;
        assert_eq!(next(&mut read).await["ok"], true);
    }

    #[tokio::test]
    async fn a_token_file_is_created_once_and_reused() {
        let directory = std::env::temp_dir().join(format!("pearl-token-{}", rand::random::<u64>()));
        let path = directory.join("control-token");
        let first = local_token(Some(&path)).unwrap();
        let second = local_token(Some(&path)).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.len(), TOKEN_BYTES * 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "the token must not be readable by others");
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn translates_session_events_into_the_launcher_shape() {
        let peer = crate::identity::Identity::generate().unwrap().node_id();
        let connecting = session_event_json(&SessionEvent::Punching {
            peer,
            session: "s-0102030405060708".to_owned(),
        });
        assert_eq!(connecting["event"], "peer_state");
        assert_eq!(connecting["state"], "connecting");

        let ready = session_event_json(&SessionEvent::PathReady {
            peer,
            path: PathKind::DirectIpv6,
            rtt: Duration::from_millis(12),
        });
        assert_eq!(ready["state"], "direct_ip6");
        assert_eq!(ready["rtt_ms"], 12);

        let lan = session_event_json(&SessionEvent::GuestProxyReady {
            local_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 25_566)),
        });
        assert_eq!(lan["event"], "lan_ready");
        assert_eq!(lan["local_port"], 25_566);
    }
}
