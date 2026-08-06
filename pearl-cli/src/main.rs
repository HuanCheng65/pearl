use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use pearl_core::invite::Invite;
use pearl_core::probe::{self, ProbeOptions};
use pearl_core::session::{
    self, HostOptions, JoinOptions, MinecraftSource, SessionEvent, SessionOptions,
};
use pearl_core::settings;
use pearl_core::sidecar::{self, Sidecar};
use tracing_subscriber::EnvFilter;

mod status;

/// Diagnostics go to stderr so the status lines on stdout stay pipeable.
const DEFAULT_LOG_FILTER: &str = "pearl_cli=info,pearl_core=info";

#[derive(Debug, Parser)]
#[command(
    name = "pearl",
    version,
    about = "Pearl P2P connectivity sidecar",
    after_help = "Diagnostics are written to stderr. Set RUST_LOG=pearl_core=debug for per-candidate \
                  hole-punch detail, or RUST_LOG=debug to include the QUIC stack."
)]
struct Cli {
    /// Write diagnostics to this file instead of standard error.
    ///
    /// The status display owns the terminal, so diagnostics sharing it have to
    /// be woven in around the redrawing. Sending them to a file keeps the two
    /// apart without depending on a shell redirect.
    #[arg(long, global = true, value_name = "PATH")]
    log_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Inspect local interfaces and classify the current NAT mapping.
    Probe {
        /// Preferred UDP port. Defaults to the one chosen for this machine on
        /// first run, and falls back to an ephemeral port when occupied.
        #[arg(long)]
        port: Option<u16>,

        /// Per-server STUN timeout in milliseconds.
        #[arg(long, default_value_t = 1_500)]
        timeout_ms: u64,

        /// STUN server in host:port form. Repeat the flag to compare mappings.
        #[arg(long = "stun", action = clap::ArgAction::Append)]
        stun_servers: Vec<String>,

        /// Ignore IPv6 and report the machine as IPv4 only.
        #[arg(long)]
        no_ipv6: bool,

        /// Do not ask the router to forward a port.
        #[arg(long)]
        no_port_mapping: bool,

        /// Emit the full machine-readable report.
        #[arg(long)]
        json: bool,
    },

    /// Create a room and forward guest traffic to a local Minecraft server.
    Host {
        /// Port printed by Minecraft after opening the world to LAN. Without
        /// this Pearl listens for the game's own announcement of the world,
        /// which needs no port and no path.
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..), conflicts_with = "mc_log")]
        mc_port: Option<u16>,

        /// Minecraft log to watch instead, usually .minecraft/logs/latest.log.
        /// Pearl picks up the port the game prints, including after the world
        /// is closed and reopened.
        #[arg(long)]
        mc_log: Option<PathBuf>,

        #[command(flatten)]
        session: SessionArgs,
    },

    /// Run as a sidecar so a launcher can drive Pearl over JSON-RPC.
    Serve {
        /// Loopback address for the control interface. Without it Pearl talks
        /// over its own stdin and stdout, which needs no token.
        #[arg(long)]
        listen: Option<SocketAddr>,

        /// File holding the local control token. The platform configuration
        /// directory is used by default.
        #[arg(long)]
        token_file: Option<PathBuf>,

        /// Print the token instead of keeping it to the token file.
        #[arg(long)]
        print_token: bool,

        #[command(flatten)]
        session: SessionArgs,
    },

    /// Join a room and expose the host through a local TCP port.
    Join {
        /// The twelve digits the host read out, as "483920 517304", as one
        /// run of digits, or as a pearl:// link.
        #[arg(value_name = "INVITATION")]
        invite: Invite,

        /// Local Minecraft proxy port. Zero selects an available port.
        #[arg(long, default_value_t = 0)]
        local_port: u16,

        #[command(flatten)]
        session: SessionArgs,
    },
}

#[derive(Debug, Args)]
struct SessionArgs {
    /// Signaling service base URL. Set PEARL_SIGNAL once instead of passing
    /// this to every command; a local `wrangler dev` is `http://127.0.0.1:8787`.
    // The deployed service rather than a local one. A downloaded binary whose
    // default is loopback is a binary that does nothing until its user finds
    // out about this flag, and working on the signaling side — the case the
    // loopback default served — is the case that already knows to override it.
    #[arg(
        long,
        env = "PEARL_SIGNAL",
        default_value = "https://pearl.huanchengfly.top"
    )]
    signal: String,

    /// Ed25519 identity file. The platform configuration directory is used by default.
    #[arg(long)]
    identity: Option<PathBuf>,

    /// Name shown to room members.
    #[arg(long)]
    name: Option<String>,

    /// Preferred UDP port. Defaults to the one chosen for this machine on
    /// first run, and falls back to an ephemeral port when occupied.
    #[arg(long)]
    udp_port: Option<u16>,

    /// Ignore IPv6 and connect over IPv4 only. Where both players have working
    /// IPv6 the direct v6 path always wins; this is how you exercise the hole
    /// punching that everyone else depends on. Both ends have to pass it.
    #[arg(long)]
    no_ipv6: bool,

    /// Do not ask the router to forward a port. Pearl normally tries PCP,
    /// NAT-PMP and UPnP, any of which saves it from guessing at the NAT.
    #[arg(long)]
    no_port_mapping: bool,

    /// Per-server STUN timeout in milliseconds.
    #[arg(long, default_value_t = 1_500)]
    stun_timeout_ms: u64,

    /// STUN server in host:port form. Repeat the flag to replace the default pool.
    #[arg(long = "stun", action = clap::ArgAction::Append)]
    stun_servers: Vec<String>,

    /// Skip direct paths and insist on being carried by another player in the
    /// room. Slower, and it spends someone else's bandwidth; this exists to
    /// exercise forwarding on a network where a direct path would always win.
    #[arg(long, hide = true)]
    relay_only: bool,
}

impl SessionArgs {
    fn into_options(self, default_name: &str) -> Result<SessionOptions> {
        // The name the interface remembered, when this run did not name one.
        // A machine that has been given a name should go by it whichever way
        // Pearl is started; `default_name` is only for a machine that never
        // has been.
        //
        // Read but not written: a name passed here is usually a throwaway for
        // a test — the two ends of one are told apart by being Steve and Alex —
        // and remembering those would overwrite a real choice made elsewhere.
        let display_name = self
            .name
            .or_else(|| settings::Settings::load().display_name)
            .unwrap_or_else(|| default_name.to_owned());
        let display_name = settings::validate_display_name(&display_name)?;

        Ok(SessionOptions {
            signal_base: self.signal,
            identity_path: self.identity,
            display_name,
            probe: probe_options(
                self.udp_port,
                self.stun_timeout_ms,
                self.stun_servers,
                !self.no_ipv6,
                !self.no_port_mapping,
            ),
            relay_only: self.relay_only,
        })
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Err(error) = init_logging(cli.log_file.as_deref()) {
        eprintln!("pearl failed: {error:#}");
        return ExitCode::FAILURE;
    }
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("pearl failed: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn init_logging(log_file: Option<&std::path::Path>) -> Result<()> {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_FILTER));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false);
    match log_file {
        Some(path) => {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .with_context(|| format!("open the log file at {}", path.display()))?;
            // Nothing on a terminal to weave around, and no colour either: a
            // file full of escape codes is worse than one without them.
            builder
                .with_ansi(false)
                .with_writer(std::sync::Mutex::new(file))
                .init();
        }
        // Through the status display where there is one, so a log line and a
        // redraw do not land on the same row of the same screen. No colour:
        // the panel draws text into cells and would print the escape codes.
        None => builder
            .with_ansi(false)
            .with_writer(status::Diagnostics)
            .init(),
    }
    Ok(())
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Probe {
            port,
            timeout_ms,
            stun_servers,
            no_ipv6,
            no_port_mapping,
            json,
        } => {
            let report = probe::run(probe_options(
                port,
                timeout_ms,
                stun_servers,
                !no_ipv6,
                !no_port_mapping,
            ))
            .await
            .context("probe network")?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).context("serialize probe report")?
                );
            } else {
                print_report(&report);
            }
            // A probe asks the gateway for a forward like a session does, and
            // then exits with nothing listening on it. Leaving it behind is
            // what makes the next run collide with a mapping of its own making.
            release_port_mapping().await;
            Ok(())
        }
        Command::Host {
            mc_port,
            mc_log,
            session,
        } => {
            let minecraft = match (mc_port, mc_log) {
                (Some(port), _) => MinecraftSource::Port(port),
                (None, Some(path)) => MinecraftSource::Log(path),
                // Neither is the ordinary case: the game announces the world
                // it opened, so nothing has to be passed at all.
                (None, None) => MinecraftSource::Discovered,
            };
            let options = HostOptions {
                session: session.into_options("Host")?,
                minecraft,
                // The command line names its port up front (`--mc-port`);
                // there is no interface to name one mid-session from.
                shared_port: None,
            };
            let name = options.session.display_name.clone();
            run_session(|stop| {
                with_status("hosting", name, |emit| {
                    session::run_host(options, stop, emit)
                })
            })
            .await
        }
        Command::Join {
            invite,
            local_port,
            session,
        } => {
            let options = JoinOptions {
                session: session.into_options("Guest")?,
                invite,
                local_port,
            };
            let name = options.session.display_name.clone();
            run_session(|stop| {
                with_status("joined", name, |emit| {
                    session::run_join(options, stop, emit)
                })
            })
            .await
        }
        Command::Serve {
            listen,
            token_file,
            print_token,
            session,
        } => {
            let sidecar = Sidecar::new(session.into_options("Pearl")?);
            match listen {
                Some(address) => {
                    let token = sidecar::local_token(token_file.as_deref())
                        .context("read the local control token")?;
                    if print_token {
                        println!("{token}");
                    }
                    let bound = sidecar.serve_tcp(address, token).await?;
                    // stderr, so a launcher parsing stdout for the token is
                    // not confused by a status line.
                    eprintln!("Control          listening on {}", bound.local_addr);
                    run_until_interrupt(async move {
                        bound.wait().await;
                        Ok(())
                    })
                    .await
                }
                None => run_until_interrupt(async move { sidecar.serve_stdio().await }).await,
            }
        }
    }
}

/// Runs a session with a display attached.
///
/// The display needs a clock as much as it needs events: elapsed times and a
/// spinner have to move while nothing is happening, which is exactly when
/// somebody is looking at it. So events go through a channel and the loop here
/// owns both.
async fn with_status<F, Fut>(role: &'static str, name: String, session: F) -> Result<()>
where
    F: FnOnce(Box<dyn FnMut(SessionEvent) + Send>) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let (events, mut inbox) = tokio::sync::mpsc::unbounded_channel();
    let mut output = status::Output::new(role, name);
    let session = session(Box::new(move |event| {
        let _ = events.send(event);
    }));
    tokio::pin!(session);

    let mut ticker = tokio::time::interval(status::TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let result = loop {
        tokio::select! {
            outcome = &mut session => break outcome,
            Some(event) = inbox.recv() => output.handle(event),
            _ = ticker.tick() => output.tick(),
            () = output.stopped() => break Ok(()),
        }
    };
    // Whatever the session said on its way out, including why it stopped.
    while let Ok(event) = inbox.try_recv() {
        output.handle(event);
    }
    release_port_mapping().await;
    output.finish();
    result
}

/// How long to spend handing a forwarded port back before quitting anyway.
///
/// A gateway that has stopped answering must not hold up somebody who pressed
/// q. The mapping outlives this process either way; the worst a timeout costs
/// is that the next run has to clear it instead.
const RELEASE_BUDGET: Duration = Duration::from_millis(1_500);

async fn release_port_mapping() {
    if tokio::time::timeout(RELEASE_BUDGET, pearl_core::portmap::release())
        .await
        .is_err()
    {
        tracing::debug!("the gateway did not take its forwarded port back in time");
    }
}

fn probe_options(
    port: Option<u16>,
    timeout_ms: u64,
    stun_servers: Vec<String>,
    ipv6: bool,
    port_mapping: bool,
) -> ProbeOptions {
    let mut options = ProbeOptions {
        // A machine that has never run Pearl draws a port here and keeps it.
        port: port.unwrap_or_else(probe::preferred_port),
        timeout: Duration::from_millis(timeout_ms),
        ipv6,
        port_mapping,
        ..ProbeOptions::default()
    };
    if !stun_servers.is_empty() {
        options.stun_servers = stun_servers;
        options.success_target = None;
    }
    options
}

async fn run_until_interrupt<F>(future: F) -> Result<()>
where
    F: Future<Output = Result<()>>,
{
    tokio::pin!(future);
    tokio::select! {
        result = &mut future => result,
        interrupted = tokio::signal::ctrl_c() => {
            interrupted.context("listen for Ctrl-C")?;
            println!("Pearl session stopped");
            Ok(())
        }
    }
}

/// Runs a session, and on Ctrl-C asks it to stop rather than dropping it.
///
/// Dropping the session would end the process without telling anybody: the
/// other players' games would sit there until their connections timed out. Ctrl
/// -C twice still leaves immediately, because a stop that will not finish must
/// not take away the way out.
async fn run_session<B, S>(build: B) -> Result<()>
where
    B: FnOnce(session::StopSignal) -> S,
    S: Future<Output = Result<()>>,
{
    let (handle, signal) = session::stop_channel();
    let session = build(signal);
    tokio::pin!(session);

    tokio::select! {
        result = &mut session => return result,
        interrupted = tokio::signal::ctrl_c() => interrupted.context("listen for Ctrl-C")?,
    }

    println!("Leaving the room, so the other players are told rather than left waiting...");
    handle.stop();
    tokio::select! {
        result = &mut session => result,
        interrupted = tokio::signal::ctrl_c() => {
            interrupted.context("listen for Ctrl-C")?;
            println!("Stopped without waiting");
            Ok(())
        }
    }
}

fn print_report(report: &probe::ProbeReport) {
    println!("UDP socket       {}", report.listen_addr);
    if let Some(port) = report.port_taken {
        println!("                 port {port} was already in use, so this is another one");
    }
    println!("Forwarded port   {}", report.forwarded);
    println!("NAT class        {:?}", report.nat.class);
    println!("Global IPv6      {}", yes_no(report.nat.ip6));
    println!("UDP blocked      {}", yes_no(report.nat.udp_blocked));
    println!("Same address     {}", yes_no(report.nat.ip_stable));
    if !report.nat.ip_stable {
        println!(
            "                 the servers below saw this machine at different public\n\
             \x20                addresses, so a carrier NAT is picking one per\n\
             \x20                destination. No IPv4 address published here is\n\
             \x20                reachable by another player."
        );
    }
    println!();
    println!("Candidates");
    for candidate in &report.candidates {
        println!(
            "  {:<5} {}",
            format!("{:?}", candidate.kind),
            candidate.addr
        );
    }
    println!();
    println!("STUN observations");
    for observation in &report.observations {
        match (observation.mapped_addr, &observation.error) {
            (Some(address), _) => println!("  {:<32} {address}", observation.server),
            (_, Some(error)) => println!("  {:<32} {error}", observation.server),
            _ => println!("  {:<32} no result", observation.server),
        }
    }
}

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}
