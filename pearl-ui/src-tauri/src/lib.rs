//! The interface's own backend.
//!
//! Pearl's library is linked in directly rather than driven over the sidecar
//! protocol. The sidecar exists so that a launcher written in something other
//! than Rust can drive Pearl; this process is Rust, holds the session itself,
//! and would gain nothing from a loopback socket, a token file and a second
//! copy of every event but the ways all three can fail.
//!
//! What it does borrow from the sidecar is the vocabulary: events reach the
//! interface as the same JSON objects a launcher would receive (DESIGN §8), so
//! there is one set of names for one set of facts.

use std::sync::Arc;
use std::time::Duration;

use pearl_core::invite::Invite;
use pearl_core::probe::{self, ProbeOptions};
use pearl_core::session::{
    self, HostOptions, JoinOptions, MinecraftSource, SessionEvent, SessionOptions,
};
use pearl_core::sidecar::session_event_json;
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::Mutex;

/// Where the room service lives. Overridable for development, because a local
/// Worker is how the signaling side is worked on.
///
/// A domain of the project's own rather than a `workers.dev` subdomain: that
/// one is reachable from mainland China only sometimes (DESIGN §附录), and a
/// room code that works on some networks and not others is worse than one that
/// never worked.
const DEFAULT_SIGNAL: &str = "https://pearl.huanchengfly.top";
const SIGNAL_ENV: &str = "PEARL_SIGNAL";

/// The single running session, if any.
///
/// One at a time is a product decision, not a technical limit: a player hosts
/// a world or joins one, and a window that could be doing both at once would
/// have to answer which of them the game is supposed to talk to.
#[derive(Default)]
struct Running {
    /// Tauri's handle rather than Tokio's. They have the same name and nearly
    /// the same shape, but the session is spawned onto the runtime Tauri
    /// manages, and that is what hands back a handle.
    task: Option<tauri::async_runtime::JoinHandle<()>>,
}

impl Running {
    /// Stops whatever was running. Aborting is the whole of it: every part of
    /// a session lives in tasks under this one, and the sockets close when the
    /// futures holding them are dropped.
    fn stop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

#[derive(Default)]
pub struct Sessions(Arc<Mutex<Running>>);

fn signal_base() -> String {
    std::env::var(SIGNAL_ENV).unwrap_or_else(|_| DEFAULT_SIGNAL.to_owned())
}

fn options(name: String) -> Result<SessionOptions, String> {
    let display_name = name.trim().to_owned();
    // The same bound the room service enforces. Checking it here means the
    // interface can say so before a room is created rather than after.
    if !(1..=48).contains(&display_name.encode_utf16().count()) {
        return Err("名字需要 1 到 48 个字".to_owned());
    }
    Ok(SessionOptions {
        signal_base: signal_base(),
        identity_path: None,
        display_name,
        probe: ProbeOptions {
            // A machine that has never run Pearl draws a port here and keeps
            // it, so a router forward set up once goes on applying.
            port: probe::preferred_port(),
            timeout: Duration::from_millis(1_500),
            ..ProbeOptions::default()
        },
        relay_only: false,
    })
}

/// Starts a session and forwards its events to the window until it ends.
///
/// The events go out as they happen rather than being collected: the waiting
/// is the part the player is watching. A session that fails emits the failure
/// through the same channel, because "it stopped" is a thing the interface has
/// to be able to show, not an error to be swallowed by a command's return.
async fn run<F, Fut>(app: AppHandle, sessions: State<'_, Sessions>, start: F) -> Result<(), String>
where
    F: FnOnce(Box<dyn FnMut(SessionEvent) + Send>) -> Fut + Send + 'static,
    Fut: Future<Output = anyhow::Result<()>> + Send,
{
    let state = sessions.0.clone();
    let mut running = state.lock().await;
    running.stop();

    let emitter = app.clone();
    let emit = Box::new(move |event: SessionEvent| {
        let payload = session_event_json(&event);
        if let Err(error) = emitter.emit("session", payload) {
            // The window is gone or going. Nothing here can fix that, and the
            // session is about to be torn down with it.
            tracing::debug!("could not deliver a session event: {error}");
        }
    }) as Box<dyn FnMut(SessionEvent) + Send>;

    running.task = Some(tauri::async_runtime::spawn(async move {
        if let Err(error) = start(emit).await {
            tracing::warn!("the session ended: {error:#}");
            let _ = app.emit(
                "session",
                serde_json::json!({ "event": "error", "detail": format!("{error:#}") }),
            );
        }
    }));
    Ok(())
}

#[tauri::command]
async fn host(app: AppHandle, sessions: State<'_, Sessions>, name: String) -> Result<(), String> {
    let session = options(name)?;
    run(app, sessions, move |emit| async move {
        session::run_host(
            HostOptions {
                session,
                // Nothing is asked of the player about the game: opening a
                // world to LAN makes it announce itself, and that is what a
                // host listens for.
                minecraft: MinecraftSource::Discovered,
            },
            emit,
        )
        .await
    })
    .await
}

#[tauri::command]
async fn join(
    app: AppHandle,
    sessions: State<'_, Sessions>,
    invite: String,
    name: String,
) -> Result<(), String> {
    let session = options(name)?;
    // Parsed here so a mistyped code is a message next to the field rather
    // than a session that starts and immediately dies.
    let invite: Invite = invite
        .trim()
        .parse()
        .map_err(|_| "这串邀请码看起来不对，应该是十二个数字或一条 pearl:// 链接".to_owned())?;
    run(app, sessions, move |emit| async move {
        session::run_join(
            JoinOptions {
                session,
                invite,
                // Zero takes whatever port is free. The interface shows the
                // one that was taken, and the game finds it by itself anyway.
                local_port: 0,
            },
            emit,
        )
        .await
    })
    .await
}

#[tauri::command]
async fn stop(sessions: State<'_, Sessions>) -> Result<(), String> {
    sessions.0.lock().await.stop();
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run_app() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "pearl_core=info,pearl_ui_lib=info".into()),
        )
        .init();

    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .manage(Sessions::default())
        .invoke_handler(tauri::generate_handler![host, join, stop])
        .on_window_event(|window, event| {
            // Closing the window ends the session with it. A tunnel that
            // outlived its interface would keep a world open with nothing on
            // screen to say so.
            if let tauri::WindowEvent::Destroyed = event
                && let Some(sessions) = window.try_state::<Sessions>()
            {
                let state = sessions.0.clone();
                tauri::async_runtime::spawn(async move { state.lock().await.stop() });
            }
        })
        .run(tauri::generate_context!())
        .expect("the interface failed to start");
}
