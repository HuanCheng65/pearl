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
use pearl_core::settings::{self, Settings};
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

/// How long a stopping session gets to say goodbye before it is dropped.
///
/// Long enough for [`session::run_host`]'s own goodbye timeout to run out; the
/// bound exists so a stop that hangs cannot leave the window unable to start
/// another session.
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// The single running session, if any.
///
/// One at a time is a product decision, not a technical limit: a player hosts
/// a world or joins one, and a window that could be doing both at once would
/// have to answer which of them the game is supposed to talk to.
#[derive(Default)]
struct Running {
    /// Tauri's handle rather than Tokio's. They have the same name and nearly
    /// the same shape, but the session is spawned onto the runtime Tauri
    /// manages, and that is what hands back a handle. Next to it, the way to
    /// ask the session to stop: asking beats aborting, because a session that
    /// is asked tells its peers why before it goes, so a guest sees the room
    /// close instead of a world that quietly stopped answering.
    task: Option<(tauri::async_runtime::JoinHandle<()>, session::StopHandle)>,
    /// The port the player named by hand, when a hosting session is running.
    /// Sending here moves the room's forwarding at once; `None` hands it back
    /// to whatever the game announces. Absent while joining — a guest forwards
    /// nothing.
    share: Option<tokio::sync::watch::Sender<Option<u16>>>,
}

impl Running {
    /// Stops whatever was running, waiting for it to say goodbye to its peers.
    ///
    /// Falls back to aborting, so a stop that will not finish still frees the
    /// sockets for whatever the player starts next.
    async fn stop(&mut self) {
        // The naming belongs to the session it was made in; the next room
        // starts back on following the game.
        self.share = None;
        if let Some((mut task, stop)) = self.task.take() {
            stop.stop();
            if tokio::time::timeout(STOP_TIMEOUT, &mut task).await.is_err() {
                tracing::warn!("a session did not stop in time");
                task.abort();
            }
        }
    }
}

#[derive(Default)]
pub struct Sessions(Arc<Mutex<Running>>);

fn signal_base() -> String {
    std::env::var(SIGNAL_ENV).unwrap_or_else(|_| DEFAULT_SIGNAL.to_owned())
}

fn options(name: String) -> Result<SessionOptions, String> {
    // The same check the command line and the sidecar make, so the three of
    // them reject the same names, and reject them before a room is created
    // rather than after.
    let display_name = settings::validate_display_name(&name).map_err(|error| error.to_string())?;
    // The name a session was actually started with is the one worth
    // remembering. Failing to write it is not a reason to refuse the session:
    // the player would lose the room over a settings file.
    if let Err(error) = Settings::remember_display_name(&display_name) {
        tracing::debug!("could not remember the display name: {error:#}");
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
async fn run<F, Fut>(
    app: AppHandle,
    sessions: State<'_, Sessions>,
    share: Option<tokio::sync::watch::Sender<Option<u16>>>,
    start: F,
) -> Result<(), String>
where
    F: FnOnce(session::StopSignal, Box<dyn FnMut(SessionEvent) + Send>) -> Fut + Send + 'static,
    Fut: Future<Output = anyhow::Result<()>> + Send,
{
    let state = sessions.0.clone();
    let mut running = state.lock().await;
    running.stop().await;
    running.share = share;

    let emitter = app.clone();
    let emit = Box::new(move |event: SessionEvent| {
        let payload = session_event_json(&event);
        if let Err(error) = emitter.emit("session", payload) {
            // The window is gone or going. Nothing here can fix that, and the
            // session is about to be torn down with it.
            tracing::debug!("could not deliver a session event: {error}");
        }
    }) as Box<dyn FnMut(SessionEvent) + Send>;

    let (stop, signal) = session::stop_channel();
    let task = tauri::async_runtime::spawn(async move {
        // "It ended" is a state the window has to show, not a log line: a
        // session that stops — the tunnel timed out, the host closed the room
        // — leaves nothing behind it running, and an interface that goes on
        // saying "ready" is describing a session that no longer exists. The
        // detail rides along so the reason can be said in place.
        let detail = match start(signal, emit).await {
            Ok(()) => None,
            Err(error) => {
                tracing::warn!("the session ended: {error:#}");
                Some(format!("{error:#}"))
            }
        };
        let _ = app.emit(
            "session",
            serde_json::json!({ "event": "ended", "detail": detail }),
        );
    });
    running.task = Some((task, stop));
    Ok(())
}

#[tauri::command]
async fn host(app: AppHandle, sessions: State<'_, Sessions>, name: String) -> Result<(), String> {
    let session = options(name)?;
    // The naming starts empty: the ordinary room follows the game. The sender
    // stays behind for `share_port` to write to.
    let (share, shared_port) = tokio::sync::watch::channel(None);
    run(app, sessions, Some(share), move |stop, emit| async move {
        session::run_host(
            HostOptions {
                session,
                // Nothing is asked of the player about the game: opening a
                // world to LAN makes it announce itself, and that is what a
                // host listens for.
                minecraft: MinecraftSource::Discovered,
                shared_port: Some(shared_port),
            },
            stop,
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
    run(app, sessions, None, move |stop, emit| async move {
        session::run_join(
            JoinOptions {
                session,
                invite,
                // Zero takes whatever port is free. The interface shows the
                // one that was taken, and the game finds it by itself anyway.
                local_port: 0,
            },
            stop,
            emit,
        )
        .await
    })
    .await
}

#[tauri::command]
async fn stop(sessions: State<'_, Sessions>) -> Result<(), String> {
    sessions.0.lock().await.stop().await;
    Ok(())
}

/// Points the room's forwarding at a port the player named, or with `None`
/// hands it back to following the game. Only a hosting session has anything
/// to point.
#[tauri::command]
async fn share_port(sessions: State<'_, Sessions>, port: Option<u16>) -> Result<(), String> {
    if port == Some(0) {
        return Err("端口需要在 1 到 65535 之间".to_owned());
    }
    let running = sessions.0.lock().await;
    let Some(share) = &running.share else {
        return Err("没有正在运行的房间".to_owned());
    };
    share.send(port).map_err(|_| "会话已经结束".to_owned())
}

/// The name this machine last went by, if it has ever gone by one.
#[tauri::command]
fn remembered_name() -> Option<String> {
    Settings::load().display_name
}

/// Remembers a name the player typed without starting a session with it.
///
/// Starting one remembers it too, but a name typed and then thought better of
/// should still be there tomorrow — losing it because the room was never opened
/// would make the field feel like it forgets at random.
#[tauri::command]
fn remember_name(name: String) -> Result<(), String> {
    Settings::remember_display_name(&name)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// Starts writing every log line to a daily file next to the settings, keeping
/// a week of them.
///
/// The file exists for the bug report nobody planned for: connection trouble
/// shows up at a friend's place on a Tuesday, and asking a player to relaunch
/// the app from a terminal with `RUST_LOG` set — through PowerShell quoting, a
/// windowed subsystem and a redirect — is where the report usually dies. The
/// file gets `debug` for Pearl's own crates because path scheduling and probe
/// traffic are exactly what those reports need, while stderr keeps the quiet
/// default. `RUST_LOG` still overrides both.
///
/// Returns the guard that flushes the writer; dropping it silences the file,
/// so `run_app` holds it for the life of the process. `None` if the directory
/// cannot be made — the app must not refuse to start over a log file.
fn file_log() -> Option<(
    tracing_appender::non_blocking::NonBlocking,
    tracing_appender::non_blocking::WorkerGuard,
)> {
    let project = directories::ProjectDirs::from("dev", "pearl", "Pearl")?;
    let logs = project.data_local_dir().join("logs");
    // The appender makes the directory itself, but its pruner looks first and
    // grumbles on stderr when it finds nothing; making it here keeps the very
    // first launch quiet.
    std::fs::create_dir_all(&logs).ok()?;
    let appender = tracing_appender::rolling::Builder::new()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix("pearl")
        .filename_suffix("log")
        .max_log_files(7)
        .build(&logs)
        .ok()?;
    Some(tracing_appender::non_blocking(appender))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run_app() {
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;

    let filter = |quiet: &str| {
        tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(quiet))
    };
    let stderr = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_filter(filter("pearl_core=info,pearl_ui_lib=info"));
    let (file, guard) = match file_log() {
        Some((writer, guard)) => (
            Some(
                tracing_subscriber::fmt::layer()
                    .with_writer(writer)
                    .with_ansi(false)
                    .with_filter(filter("pearl_core=debug,pearl_ui_lib=debug")),
            ),
            Some(guard),
        ),
        None => (None, None),
    };
    tracing_subscriber::registry()
        .with(stderr)
        .with(file)
        .init();
    // Flushes buffered lines on exit for as long as it is alive, which must be
    // the life of the process.
    let _guard = guard;

    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .manage(Sessions::default())
        .invoke_handler(tauri::generate_handler![
            host,
            join,
            stop,
            share_port,
            remembered_name,
            remember_name
        ])
        .on_window_event(|window, event| {
            // Closing the window ends the session with it. A tunnel that
            // outlived its interface would keep a world open with nothing on
            // screen to say so.
            if let tauri::WindowEvent::Destroyed = event
                && let Some(sessions) = window.try_state::<Sessions>()
            {
                let state = sessions.0.clone();
                tauri::async_runtime::spawn(async move { state.lock().await.stop().await });
            }
        })
        .run(tauri::generate_context!())
        .expect("the interface failed to start");
}
