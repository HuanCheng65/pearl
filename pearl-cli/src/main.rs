use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use pearl_core::invite::Invite;
use pearl_core::probe::{self, ProbeOptions};
use pearl_core::punch::PathKind;
use pearl_core::session::{
    self, HostOptions, JoinOptions, MinecraftSource, SessionEvent, SessionOptions,
};
use pearl_core::sidecar::{self, Sidecar};
use tracing_subscriber::EnvFilter;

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
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Inspect local interfaces and classify the current NAT mapping.
    Probe {
        /// Preferred UDP port. Pearl falls back to an ephemeral port when occupied.
        #[arg(long, default_value_t = probe::DEFAULT_UDP_PORT)]
        port: u16,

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
        /// Port printed by Minecraft after opening the world to LAN.
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..), conflicts_with = "mc_log", required_unless_present = "mc_log")]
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
    /// this to every command.
    #[arg(long, env = "PEARL_SIGNAL", default_value = "http://127.0.0.1:8787")]
    signal: String,

    /// Ed25519 identity file. The platform configuration directory is used by default.
    #[arg(long)]
    identity: Option<PathBuf>,

    /// Name shown to room members.
    #[arg(long)]
    name: Option<String>,

    /// Preferred UDP port. Pearl falls back to an ephemeral port when occupied.
    #[arg(long, default_value_t = probe::DEFAULT_UDP_PORT)]
    udp_port: u16,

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
        let display_name = self
            .name
            .unwrap_or_else(|| default_name.to_owned())
            .trim()
            .to_owned();
        if !(1..=48).contains(&display_name.encode_utf16().count()) {
            bail!("display name must contain 1 to 48 characters");
        }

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
    init_logging();
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("pearl failed: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn init_logging() {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_FILTER));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .init();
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
                (None, None) => bail!("pass either --mc-port or --mc-log"),
            };
            let options = HostOptions {
                session: session.into_options("Host")?,
                minecraft,
            };
            run_until_interrupt(session::run_host(options, print_session_event)).await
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
            run_until_interrupt(session::run_join(options, print_session_event)).await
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

fn probe_options(
    port: u16,
    timeout_ms: u64,
    stun_servers: Vec<String>,
    ipv6: bool,
    port_mapping: bool,
) -> ProbeOptions {
    let mut options = ProbeOptions {
        port,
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

fn print_session_event(event: SessionEvent) {
    match event {
        SessionEvent::IdentityReady { node_id } => println!("Node ID          {node_id}"),
        SessionEvent::NetworkReady {
            listen_addr,
            nat,
            port_taken,
            forwarded,
        } => {
            println!(
                "Network          UDP {} · NAT {:?} · IPv6 {}",
                listen_addr.port(),
                nat.class,
                yes_no(nat.ip6),
            );
            println!("Forwarded port   {forwarded}");
            if let Some(port) = port_taken {
                println!("                 port {port} was already in use, so this is another one");
                println!(
                    "                 a router forward or firewall rule for {port} does nothing"
                );
            }
        }
        SessionEvent::RoomCreated { code, invite } => {
            println!("Room code        {code}");
            println!("Invitation       {}", invite.spoken());
            println!("Or send          {invite}");
        }
        SessionEvent::WaitingForPeer => println!("Connection       waiting for peer endpoint"),
        SessionEvent::Punching { peer, session } => {
            println!("Hole punching    {peer} · {session}")
        }
        SessionEvent::PathReady { peer, path, rtt } => println!(
            "Path ready       {peer} · {} · {:.1} ms",
            path_name(path),
            rtt.as_secs_f64() * 1_000.0,
        ),
        SessionEvent::PathFailed { peer, detail } => {
            println!("Path failed      {peer}");
            print_wrapped(&detail);
        }
        SessionEvent::PathChanged {
            peer,
            from,
            to,
            rtt,
        } => println!(
            "Path switched    {peer} · {} → {} · {:.1} ms",
            path_name(from),
            path_name(to),
            rtt.as_secs_f64() * 1_000.0,
        ),
        SessionEvent::PathLost { peer } => {
            println!("Path lost        {peer} · looking for another way through")
        }
        SessionEvent::RelayedPath { peer, carrier } => {
            println!("Relayed path     {peer} · carried by {carrier}")
        }
        SessionEvent::Forwarding {
            peers,
            rate_kbps,
            total_mb,
        } => println!(
            "Forwarding       {} player(s) · {rate_kbps} kbps · {total_mb:.1} MB so far",
            peers.len(),
        ),
        SessionEvent::PathSwitchCost {
            peer,
            from,
            to,
            lost_packets,
            congestion_events,
            rtt_before,
            rtt_after,
        } => println!(
            "Switch cost      {peer} · {} · {lost_packets} lost · {congestion_events} congestion events · {:.1} → {:.1} ms",
            if from.crosses_classes(to) {
                format!("{} → {} (across classes)", path_name(from), path_name(to))
            } else {
                format!("{} (same class)", path_name(to))
            },
            rtt_before.as_secs_f64() * 1_000.0,
            rtt_after.as_secs_f64() * 1_000.0,
        ),
        SessionEvent::Connected { peer } => println!("Connected        {peer}"),
        SessionEvent::Disconnected { peer, detail } => match detail {
            Some(detail) => println!("Disconnected     {peer} · {detail}"),
            None => println!("Disconnected     {peer}"),
        },
        SessionEvent::RoomLocked { wrong_passwords } => {
            println!("Room locked      {wrong_passwords} wrong passwords · nobody else can join");
            println!("                 someone may be guessing; restart Pearl for a new invitation")
        }
        SessionEvent::SignalOnline => println!("Signaling        connected"),
        SessionEvent::SignalOffline { detail } => {
            println!("Signaling        offline · {detail}");
            println!("                 connected players are unaffected; new players cannot join")
        }
        SessionEvent::GuestProxyReady { local_addr } => {
            println!("Minecraft        connect to {local_addr}")
        }
        SessionEvent::WatchingGameLog { path } => {
            println!("Game log         watching {}", path.display());
            println!("                 open your world to LAN and Pearl picks up the port")
        }
        SessionEvent::AnnouncedToLan { motd } => {
            println!("LAN discovery    listed as \"{motd}\" in the multiplayer screen")
        }
    }
}

fn path_name(path: PathKind) -> &'static str {
    match path {
        PathKind::Lan => "LAN",
        PathKind::DirectIpv6 => "direct IPv6",
        PathKind::Mapped => "forwarded port",
        PathKind::Punched => "UDP punched",
        PathKind::Via => "relayed",
    }
}

/// Prints an explanation under a status line, wrapped to the column the other
/// lines start at.
///
/// The reason a connection failed is a sentence or three, not a field value.
/// Left on one line it runs off the terminal and the part that says what to do
/// about it is the part that scrolls away.
fn print_wrapped(text: &str) {
    const INDENT: &str = "                 ";
    const WIDTH: usize = 62;

    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > WIDTH {
            println!("{INDENT}{line}");
            line.clear();
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        println!("{INDENT}{line}");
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
        print_wrapped(
            "the servers below saw this machine at different public addresses, so a \
             carrier NAT is picking one per destination. No IPv4 address published here \
             is reachable by another player; a direct path needs IPv6 or a local network.",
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
