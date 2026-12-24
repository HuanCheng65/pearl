use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::Context;
use if_addrs::get_if_addrs;
use quinn::AsyncUdpSocket;
use serde::{Deserialize, Serialize};

use crate::magicsock::{MagicSocket, StunStream};
use crate::network::SocketSet;
use crate::portmap;
use crate::stun;

pub const DEFAULT_STUN_SERVERS: &[&str] = &[
    "stun.miwifi.com:3478",
    "stun.chat.bilibili.com:3478",
    "stun.douyucdn.cn:18000",
    "stun.hitv.com:3478",
    "stun.cloudflare.com:3478",
];

/// The bottom of the range Pearl draws its UDP port from, and the port itself
/// on a machine that cannot remember one.
///
/// Two things pin this number down. It has to sit below 32768, underneath
/// every ephemeral range the three desktop platforms hand out, or the kernel
/// may give it away to an unrelated program and the one reason to have a
/// settled port — a router forward that keeps working — is gone. And it has to
/// stay clear of what popular VPNs claim: Pearl used 41641 for a while, which
/// is both inside Linux's ephemeral range and Tailscale's default, so no
/// machine running Tailscale ever got it. The value sits near Minecraft's
/// 25565 to be memorable, avoiding 25575, which the game uses for RCON.
///
/// See [`preferred_port`] for why every machine no longer uses this one.
pub const DEFAULT_UDP_PORT: u16 = 25_585;

/// How far above [`DEFAULT_UDP_PORT`] a machine's own port may land.
///
/// Wide enough that a household is unlikely to draw the same number twice —
/// five machines collide about one time in a hundred — and narrow enough that
/// every port stays in one recognisable band below 32768.
const PORT_SPREAD: u16 = 1_024;

// Checked where the numbers are, so a later edit to either fails the build
// rather than a test. The whole point of settling on a port is that the kernel
// will not hand it to something else while Pearl is not running, so the top of
// the range stays under the lowest ephemeral range of the three desktop
// platforms — Linux starts at 32768. And nothing drawn may land on what the
// game itself listens on: 25565 for the server, 25575 for RCON.
const _: () = assert!(DEFAULT_UDP_PORT as u32 + PORT_SPREAD as u32 <= 32_767);
const _: () = assert!(DEFAULT_UDP_PORT > 25_575);

/// The UDP port this machine prefers, chosen once and kept.
///
/// A single number shared by every installation cannot work on a network where
/// two of them run at the same time. Both would bind it locally without
/// complaint — the contention is at the router, which can only forward its own
/// port 25585 to one machine. The second one is refused, falls back to whatever
/// port the gateway offers instead, and that forward is worthless behind a
/// carrier NAT: the only thing it could have done is admit strangers to the
/// port this socket sends from, and it is on a different one.
///
/// So each machine draws its own and writes it down. Drawn rather than derived
/// from anything about the machine, because the things that identify one —
/// interface addresses, which interface is default — are exactly the things
/// that change when somebody moves from Wi-Fi to a cable, and the number has to
/// outlive that to be worth having. A machine that cannot write the file gets
/// the shared default and the old behaviour with it.
pub fn preferred_port() -> u16 {
    match remembered_port() {
        Ok(port) => port,
        Err(error) => {
            tracing::debug!(%error, "keeping the shared default UDP port");
            DEFAULT_UDP_PORT
        }
    }
}

fn remembered_port() -> anyhow::Result<u16> {
    let path = directories::ProjectDirs::from("dev", "pearl", "Pearl")
        .context("platform does not provide a configuration directory")?
        .config_dir()
        .join("udp-port");

    match std::fs::read_to_string(&path) {
        Ok(text) => return text.trim().parse().context("read the stored UDP port"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("open the stored UDP port"),
    }

    let port = DEFAULT_UDP_PORT + rand::random::<u16>() % PORT_SPREAD;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).context("create the configuration directory")?;
    }
    std::fs::write(&path, port.to_string()).context("store the chosen UDP port")?;
    tracing::info!(port, "chose a UDP port for this machine");
    Ok(port)
}

#[derive(Debug, Clone)]
pub struct ProbeOptions {
    pub port: u16,
    pub timeout: Duration,
    pub stun_servers: Vec<String>,
    pub success_target: Option<usize>,
    /// Whether to use IPv6 at all. Clearing this is how a test forces the
    /// hole punching to run on a network where a direct v6 path would win.
    pub ipv6: bool,
    /// Whether to ask the gateway to forward the port. Clearing it is for
    /// measuring what the rest of the path layer manages without one.
    pub port_mapping: bool,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        Self {
            port: DEFAULT_UDP_PORT,
            ipv6: true,
            port_mapping: true,
            timeout: Duration::from_millis(1_500),
            stun_servers: DEFAULT_STUN_SERVERS
                .iter()
                .map(ToString::to_string)
                .collect(),
            success_target: Some(2),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NatClass {
    None,
    Eim,
    Edm,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Candidate {
    pub kind: CandidateKind,
    pub addr: SocketAddr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CandidateKind {
    Lan,
    Ip6,
    Stun,
    /// A port the gateway agreed to forward. Unlike a STUN observation, which
    /// only describes a mapping the NAT made for one destination, this one
    /// accepts packets from anybody, so a peer reaches it without any
    /// coordination at all.
    Mapped,
}

impl fmt::Display for CandidateKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Lan => "lan",
            Self::Ip6 => "ip6",
            Self::Stun => "stun",
            Self::Mapped => "mapped",
        })
    }
}

/// A candidate list on one line, for a log that has to explain a failure after
/// the fact.
///
/// A count says nothing. Which addresses a peer offered, and which public port
/// its NAT had put it on at the time, is the difference between "the guessing
/// missed" and "three of the four addresses led nowhere, so the window went
/// mostly on those" — and between a run that failed and one that worked, when
/// the only thing that changed was the network.
pub fn describe_candidates(candidates: &[Candidate]) -> String {
    candidates
        .iter()
        .map(|candidate| format!("{}={}", candidate.kind, candidate.addr))
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatProfile {
    pub class: NatClass,
    pub ip6: bool,
    pub udp_blocked: bool,
    /// Whether every destination sees this machine at the same public address.
    ///
    /// A carrier NAT that spreads one subscriber across an address pool picks
    /// the outside address per destination. The mapping it makes towards a
    /// peer is then at an address STUN never showed us and the peer was never
    /// told, so probes aimed at the address we did publish arrive at a
    /// different subscriber entirely. No number of them fixes that: this is
    /// the line between a punch that is unlikely and one that cannot work.
    ///
    /// Two observations from different servers are needed to tell, so this
    /// stays true when fewer came back. Acting on a measurement that was never
    /// made would send working pairs to a carrier for nothing.
    #[serde(default = "stable_until_measured")]
    pub ip_stable: bool,
}

fn stable_until_measured() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StunObservation {
    pub server: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mapped_addr: Option<SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// What the gateway agreed to forward to this socket, if it was asked at all.
///
/// The candidate list cannot say this on its own: a missing `Mapped` entry
/// looks the same whether no router answered or nobody asked. Someone working
/// out why two machines will not connect needs to tell those apart, and
/// finding out currently means turning on debug logging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Forwarding {
    /// Port mapping was turned off for this session.
    Off,
    /// Asked, and nothing there speaks PCP, NAT-PMP or UPnP.
    Declined,
    /// A gateway granted a mapping on a middle network — a home router inside
    /// a carrier NAT. No peer can dial it, so no candidate is built from it,
    /// but the mapping is held: it opens that port on the inner router to
    /// sources it has not seen before, which is what punching needs from it.
    Inner { protocol: portmap::Protocol },
    /// The same, except the gateway forwarded a port other than the one this
    /// socket sends on, so it does not even do that. Told apart from a refusal
    /// because it looks like a working forward from every other angle, and the
    /// usual cause — a leftover mapping holding the port this machine wanted —
    /// is fixable.
    Misplaced { protocol: portmap::Protocol },
    /// The gateway forwards this address to this socket for the lease.
    Granted {
        address: SocketAddr,
        protocol: portmap::Protocol,
    },
}

impl fmt::Display for Forwarding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Off => f.write_str("off"),
            // "yet", because the asking outlives this report: discovery is
            // slow by design and a grant that lands later is announced then.
            Self::Declined => {
                f.write_str("none yet · no gateway has answered PCP, NAT-PMP or UPnP")
            }
            Self::Inner { protocol } => {
                write!(
                    f,
                    "{protocol} · on the router only · a second NAT is in the way"
                )
            }
            Self::Misplaced { protocol } => {
                write!(f, "{protocol} · forwarded a port this socket does not use")
            }
            Self::Granted { address, protocol } => write!(f, "{address} · {protocol}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProbeReport {
    pub listen_addr: SocketAddr,
    pub candidates: Vec<Candidate>,
    pub nat: NatProfile,
    pub observations: Vec<StunObservation>,
    /// The preferred port, when something else already held it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_taken: Option<u16>,
    pub forwarded: Forwarding,
}

#[derive(Debug)]
pub struct BoundProbe {
    pub report: ProbeReport,
    pub sockets: SocketSet,
}

pub async fn run(options: ProbeOptions) -> io::Result<ProbeReport> {
    Ok(run_bound(options).await?.report)
}

/// How long a probe stays usable (DESIGN §5.1).
///
/// A launcher starting and stopping sessions would otherwise pay two STUN
/// round trips every time, which is most of the delay before a room code
/// appears. Five minutes is short enough that a network change is caught by
/// the next probe even if the address list happens to look unchanged.
const CACHE_LIFETIME: Duration = Duration::from_secs(300);

/// What a cached report is only valid for.
///
/// A public mapping describes one local port behind one set of local
/// addresses. Change either and the cached mapping describes a socket that no
/// longer exists, so both are part of the key rather than assumed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheKey {
    port: u16,
    addresses: Vec<IpAddr>,
    stun_servers: Vec<String>,
    /// A dual-stack report claims global IPv6 and carries v6 candidates. Hand
    /// it to an IPv4-only socket and it describes addresses that socket cannot
    /// send from, so the two are not interchangeable.
    ipv6: bool,
    /// Whether a forwarded port was asked for. A report measured without one
    /// carries no mapped candidate and says forwarding is off — answering a
    /// session that did ask with it means never requesting the mapping at all,
    /// and the report it is shown describes a machine it did not configure.
    port_mapping: bool,
}

/// How many public ports of a symmetric NAT are looked at, and announced.
pub(crate) const PORT_SAMPLES: usize = 4;

static PROBE_CACHE: Mutex<Option<(CacheKey, Instant, ProbeReport)>> = Mutex::new(None);

pub async fn run_bound(options: ProbeOptions) -> io::Result<BoundProbe> {
    let sockets = match options.ipv6 {
        true => SocketSet::bind(options.port).await?,
        false => SocketSet::bind_ipv4_only(options.port).await?,
    };
    let listen_addr = sockets.ipv4().local_addr()?;
    let key = CacheKey {
        port: listen_addr.port(),
        addresses: interface_addresses()?,
        stun_servers: options.stun_servers.clone(),
        ipv6: sockets.supports_ipv6(),
        port_mapping: options.port_mapping,
    };

    let mut report = match cached(&key) {
        Some(report) => {
            tracing::debug!(port = key.port, "reusing the recent network probe");
            report
        }
        None => {
            let report = observe(
                &mut sockets.ipv4(),
                &options,
                listen_addr,
                sockets.supports_ipv6(),
            )
            .await?;
            remember(key, report.clone());
            report
        }
    };

    // Which port was wanted is a fact about this bind, not about the network,
    // so it is filled in after the cache rather than stored in it.
    report.port_taken = sockets.port_taken();
    Ok(BoundProbe { report, sockets })
}

fn cached(key: &CacheKey) -> Option<ProbeReport> {
    let cache = PROBE_CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    let (cached_key, stored_at, report) = cache.as_ref()?;
    (cached_key == key && stored_at.elapsed() < CACHE_LIFETIME).then(|| report.clone())
}

fn remember(key: CacheKey, report: ProbeReport) {
    *PROBE_CACHE.lock().unwrap_or_else(PoisonError::into_inner) =
        Some((key, Instant::now(), report));
}

/// Drops the cached probe, so the next one measures the network again.
///
/// A re-probe triggered by an address change must not be answered from a
/// cache that predates the change.
pub fn forget_cached_probe() {
    *PROBE_CACHE.lock().unwrap_or_else(PoisonError::into_inner) = None;
}

/// Re-runs the probe on a session's own socket.
///
/// Everything the report claims — the LAN addresses, the public mapping, the
/// NAT class — is a statement about that socket, so a refresh has to observe
/// it rather than a scratch socket that would have its own mapping.
pub async fn run_on_socket(
    socket: &Arc<MagicSocket>,
    options: &ProbeOptions,
) -> io::Result<ProbeReport> {
    let listen_addr = socket.local_addr()?;
    let mut stun = MagicStun {
        socket: socket.clone(),
        stream: socket.subscribe_stun(),
    };
    let mut report = observe(&mut stun, options, listen_addr, socket.supports_ipv6()).await?;
    report.port_taken = socket.port_taken();
    Ok(report)
}

/// Drives STUN over the shared session socket.
struct MagicStun {
    socket: Arc<MagicSocket>,
    stream: StunStream,
}

impl stun::StunSocket for MagicStun {
    fn is_ipv4(&self) -> bool {
        // STUN only ever runs over IPv4 here: the mapping being measured is an
        // IPv4 NAT mapping, and IPv6 candidates come from the interface list.
        true
    }

    async fn send(&mut self, payload: &[u8], target: SocketAddr) -> io::Result<()> {
        self.socket.send_to(target, payload).await
    }

    async fn recv(&mut self) -> io::Result<(Vec<u8>, SocketAddr)> {
        self.stream
            .recv()
            .await
            .map(|response| (response.packet, response.source))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "the session socket stopped routing STUN responses",
                )
            })
    }
}

async fn observe<S: stun::StunSocket>(
    socket: &mut S,
    options: &ProbeOptions,
    listen_addr: SocketAddr,
    supports_ipv6: bool,
) -> io::Result<ProbeReport> {
    let interface_ips = interface_addresses()?;
    let has_global_ipv6 = supports_ipv6 && interface_ips.iter().any(is_global_ipv6);

    // Started before the STUN queries rather than after them. The gateway
    // request needs nothing STUN produces, and on a network with no port
    // mapping protocol it takes its whole budget to find that out — time that
    // would otherwise be added to how long a room code takes to appear.
    let mapping = options
        .port_mapping
        .then(|| tokio::spawn(portmap::request(listen_addr.port())));

    let mut observations = Vec::with_capacity(options.stun_servers.len());
    let mut mapped_addresses = Vec::new();
    let mut timeout_count = 0;
    let mut servers = options.stun_servers.iter();

    for server in servers.by_ref() {
        match stun::query(socket, server, options.timeout).await {
            Ok(mapped_addr) => {
                mapped_addresses.push(mapped_addr);
                observations.push(StunObservation {
                    server: server.clone(),
                    mapped_addr: Some(mapped_addr),
                    error: None,
                });
                // Two servers agreeing describes the mapping, and stopping
                // there is most of why a room code appears quickly. Two that
                // disagree describe something else: the network has more than
                // one public address and picks between them by destination.
                // Then the rest of the pool is worth asking, because every
                // further address found is one more a peer can try — far
                // better than announcing whichever one happened to come back
                // first and hoping it is the one our packets will use.
                if options
                    .success_target
                    .is_some_and(|target| mapped_addresses.len() >= target)
                    && mapping_ip_is_stable(&mapped_addresses)
                {
                    break;
                }
            }
            Err(error) => {
                timeout_count += usize::from(error.is_timeout());
                observations.push(StunObservation {
                    server: server.clone(),
                    mapped_addr: None,
                    error: Some(error.to_string()),
                });
            }
        }
    }

    let nat_class = classify_nat(&interface_ips, listen_addr.port(), &mapped_addresses);
    // A symmetric NAT is worth a closer look: how its ports relate to each
    // other decides what a peer can do about them, and two do not show it.
    // Nothing but the ports is taken from here. An address that differs would
    // rule out guessing for a network that the first servers agreed on, and a
    // server that does not answer ends it, so a room code waits for at most
    // one.
    if nat_class == NatClass::Edm && mapping_ip_is_stable(&mapped_addresses) {
        for server in servers {
            if mapped_addresses.len() >= PORT_SAMPLES {
                break;
            }
            let Ok(mapped_addr) = stun::query(socket, server, options.timeout).await else {
                break;
            };
            if mapped_addr.ip() == mapped_addresses[0].ip() {
                mapped_addresses.push(mapped_addr);
            }
        }
    }
    let udp_blocked =
        mapped_addresses.is_empty() && timeout_count > 0 && timeout_count == observations.len();
    let mut candidates = collect_candidates(
        &interface_ips,
        listen_addr.port(),
        &mapped_addresses,
        has_global_ipv6,
    );

    // A forwarded port is worth having before anything is guessed, so it is
    // part of describing the network rather than a rescue after the guessing
    // fails. Whether the gateway's answer is worth anything can only be
    // settled here, against what STUN saw.
    let mut forwarded = Forwarding::Off;
    if let Some(mapping) = mapping {
        forwarded = Forwarding::Declined;
        let public_ip = mapped_addresses
            .iter()
            .find_map(|address| match address.ip() {
                IpAddr::V4(address) => Some(address),
                IpAddr::V6(_) => None,
            });
        let granted = mapping.await.unwrap_or_else(|joined| {
            tracing::debug!(%joined, "the port mapping request did not finish");
            None
        });
        match granted.map(|grant| portmap::accept(grant, public_ip)) {
            Some(portmap::Verdict::Reachable(mapped)) => {
                adopt_mapped_candidate(&mut candidates, mapped.external);
                forwarded = Forwarding::Granted {
                    address: mapped.external,
                    protocol: mapped.protocol,
                };
            }
            Some(portmap::Verdict::Inner(protocol)) => forwarded = Forwarding::Inner { protocol },
            Some(portmap::Verdict::Misplaced(protocol)) => {
                forwarded = Forwarding::Misplaced { protocol };
            }
            Some(portmap::Verdict::Nothing) | None => {}
        }
    }

    Ok(ProbeReport {
        listen_addr,
        candidates,
        nat: NatProfile {
            class: nat_class,
            ip6: has_global_ipv6,
            udp_blocked,
            ip_stable: mapping_ip_is_stable(&mapped_addresses),
        },
        observations,
        port_taken: None,
        forwarded,
    })
}

/// Every non-loopback, non-virtual address the machine currently holds.
///
/// A session watches this for changes: switching from Wi-Fi to a phone
/// hotspot, or a VPN coming up, replaces the addresses peers were told about,
/// and the room has to be told again.
pub fn local_addresses() -> io::Result<Vec<IpAddr>> {
    interface_addresses()
}

fn interface_addresses() -> io::Result<Vec<IpAddr>> {
    let mut addresses = BTreeSet::new();
    for interface in get_if_addrs()? {
        if is_virtual_interface(&interface.name) {
            continue;
        }
        let ip = interface.ip();
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            continue;
        }
        addresses.insert(ip);
    }
    Ok(addresses.into_iter().collect())
}

/// Turns the machine's addresses into the candidate list peers are told about.
///
/// `has_global_ipv6` is not the same question as "does this machine hold a
/// global v6 address": the socket may have no v6 half at all, either because
/// binding it failed or because IPv6 was switched off deliberately. Offering
/// v6 candidates a peer cannot be answered on costs it a full probe timeout
/// per address before it falls back, so they are left out.
fn collect_candidates(
    interface_ips: &[IpAddr],
    port: u16,
    mapped_addresses: &[SocketAddr],
    has_global_ipv6: bool,
) -> Vec<Candidate> {
    let mut lan_candidates = BTreeSet::new();
    let mut ipv6_candidates = BTreeSet::new();
    for ip in interface_ips {
        let candidate = match ip {
            IpAddr::V6(address) if has_global_ipv6 && is_global_ipv6_address(*address) => {
                Candidate {
                    kind: CandidateKind::Ip6,
                    addr: SocketAddr::new(*ip, port),
                }
            }
            IpAddr::V4(address) if is_own_lan_address(*address, mapped_addresses) => Candidate {
                kind: CandidateKind::Lan,
                addr: SocketAddr::new(*ip, port),
            },
            IpAddr::V4(_) | IpAddr::V6(_) => continue,
        };
        match candidate.kind {
            CandidateKind::Lan => lan_candidates.insert(candidate),
            CandidateKind::Ip6 => ipv6_candidates.insert(candidate),
            // Neither is derived from an interface address: a STUN
            // observation comes from the reply, a forwarded port from the
            // gateway. Both are appended by the caller.
            CandidateKind::Stun | CandidateKind::Mapped => false,
        };
    }

    let mut candidates: Vec<_> = lan_candidates.into_iter().take(8).collect();
    candidates.extend(ipv6_candidates.into_iter().take(4));
    candidates.extend(
        mapped_addresses
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .take(PORT_SAMPLES)
            .map(|mapped_addr| Candidate {
                kind: CandidateKind::Stun,
                addr: mapped_addr,
            }),
    );
    candidates
}

/// Records a forwarded port, replacing the STUN observation of the same
/// address if there is one.
///
/// A gateway often hands back the very port the socket already uses, so the
/// two describe one address. Keeping both would spend a probe on each and
/// then report whichever answered first, which would hide whether the mapping
/// is doing anything at all. The forwarded one is the truer description: it
/// accepts packets from anybody, where a STUN observation only ever described
/// a mapping the NAT made for one destination.
fn adopt_mapped_candidate(candidates: &mut Vec<Candidate>, external: SocketAddr) {
    candidates
        .retain(|candidate| candidate.kind != CandidateKind::Stun || candidate.addr != external);
    candidates.push(Candidate {
        kind: CandidateKind::Mapped,
        addr: external,
    });
}

/// Whether every server that answered saw the same public address.
///
/// Only the address is compared, never the port: ports differing per
/// destination is ordinary symmetric behaviour that hole punching is built to
/// handle, while the address differing takes the target away altogether.
fn mapping_ip_is_stable(mapped_addresses: &[SocketAddr]) -> bool {
    let mut addresses = mapped_addresses.iter().map(|address| address.ip());
    let Some(first) = addresses.next() else {
        return true;
    };
    addresses.all(|address| address == first)
}

fn classify_nat(
    interface_ips: &[IpAddr],
    local_port: u16,
    mapped_addresses: &[SocketAddr],
) -> NatClass {
    let Some(first) = mapped_addresses.first() else {
        return NatClass::Unknown;
    };

    if first.port() == local_port && interface_ips.contains(&first.ip()) {
        return NatClass::None;
    }

    if mapped_addresses.len() < 2 {
        return NatClass::Unknown;
    }

    if mapped_addresses.iter().all(|address| address == first) {
        NatClass::Eim
    } else {
        NatClass::Edm
    }
}

fn is_global_ipv6(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V6(address) if is_global_ipv6_address(*address))
}

/// Whether an interface address is worth telling a peer about as a local one.
///
/// A local candidate only pays off when the peer turns out to be on the same
/// network, so what belongs in that list is the private addresses. A globally
/// routable one means this machine is on the internet with nothing in front of
/// it, which is real and worth keeping — but only when the internet agrees
/// that is where it is.
///
/// Names alone cannot sort this out. Virtual adapters hand out globally
/// routable addresses they have no claim to, and a Windows machine offered a
/// peer one out of a range assigned to a foreign military, installed by a game
/// accelerator, under a name no prefix list would have caught. Two of the three
/// addresses it published led nowhere, and since the window is shared out
/// across candidates, the address that could answer got a third of the probes.
fn is_own_lan_address(address: std::net::Ipv4Addr, mapped_addresses: &[SocketAddr]) -> bool {
    let carrier_grade = address.octets()[0] == 100 && (64..128).contains(&address.octets()[1]);
    address.is_private()
        || address.is_link_local()
        || carrier_grade
        || mapped_addresses
            .iter()
            .any(|mapped| mapped.ip() == IpAddr::V4(address))
}

fn is_global_ipv6_address(ip: Ipv6Addr) -> bool {
    let first = ip.octets()[0];
    let second = ip.octets()[1];
    let is_unique_local = first & 0xfe == 0xfc;
    let is_link_local = first == 0xfe && second & 0xc0 == 0x80;
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_unique_local
        || is_link_local)
}

fn is_virtual_interface(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    [
        "br-",
        "cni",
        "docker",
        "flannel",
        "kube",
        "podman",
        "tailscale",
        "tap",
        "tun",
        // macOS names every tunnel utunN, so neither the mesh VPN nor the
        // proxies that take over the default route match the names above. A
        // probe there announced a mesh address and a benchmarking-range one
        // from a proxy alongside the real LAN address, and a peer has to time
        // each out: three of the four addresses it was given led nowhere, so
        // only a quarter of the probes reached the one that could answer.
        "utun",
        "vboxnet",
        "veth",
        "virbr",
        "vmnet",
        "zt",
    ]
    .iter()
    .any(|prefix| name.starts_with(prefix))
        // Windows names an adapter after the product that installed it, in
        // whatever language the machine runs in, so a prefix match reaches
        // almost none of them. These fragments are the product names
        // themselves and survive the surrounding text.
        || [
            "hyper-v",
            "openvpn",
            "tailscale",
            "tap-windows",
            "vethernet",
            "virtualbox",
            "vmware",
            "wintun",
            "wireguard",
            "wsl",
            "zerotier",
        ]
        .iter()
        .any(|fragment| name.contains(fragment))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn classifies_stable_mapping_as_eim() {
        let mapped = SocketAddr::from(([203, 0, 113, 8], 52_801));
        assert_eq!(
            classify_nat(
                &[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
                41_641,
                &[mapped, mapped]
            ),
            NatClass::Eim
        );
    }

    #[test]
    fn classifies_changed_mapping_as_edm() {
        assert_eq!(
            classify_nat(
                &[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
                41_641,
                &[
                    SocketAddr::from(([203, 0, 113, 8], 52_801)),
                    SocketAddr::from(([203, 0, 113, 8], 52_917)),
                ],
            ),
            NatClass::Edm
        );
    }

    #[test]
    fn a_port_that_moves_between_servers_is_still_one_address() {
        // The everyday symmetric NAT. Hole punching exists for exactly this,
        // so it must not be mistaken for the case nothing can reach.
        assert!(mapping_ip_is_stable(&[
            SocketAddr::from(([203, 0, 113, 8], 52_801)),
            SocketAddr::from(([203, 0, 113, 8], 52_917)),
        ]));
    }

    #[test]
    fn an_address_that_moves_between_servers_is_not_stable() {
        assert!(!mapping_ip_is_stable(&[
            SocketAddr::from(([203, 0, 113, 8], 52_801)),
            SocketAddr::from(([203, 0, 113, 9], 52_801)),
        ]));
    }

    #[test]
    fn one_observation_or_none_is_not_enough_to_call_it_unstable() {
        // Reporting an unmeasured value as false would send a pair that has a
        // working path straight to a carrier.
        assert!(mapping_ip_is_stable(&[]));
        assert!(mapping_ip_is_stable(&[SocketAddr::from((
            [203, 0, 113, 8],
            52_801
        ))]));
    }

    #[test]
    fn classifies_public_socket_as_no_nat() {
        let public_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8));
        assert_eq!(
            classify_nat(&[public_ip], 41_641, &[SocketAddr::new(public_ip, 41_641)]),
            NatClass::None
        );
    }

    #[test]
    fn keeps_one_observation_indeterminate() {
        assert_eq!(
            classify_nat(
                &[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
                41_641,
                &[SocketAddr::from(([203, 0, 113, 8], 52_801))]
            ),
            NatClass::Unknown
        );
    }

    #[test]
    fn recognizes_global_ipv6_addresses() {
        assert!(is_global_ipv6_address("2408:8207::1".parse().unwrap()));
        assert!(!is_global_ipv6_address("fe80::1".parse().unwrap()));
        assert!(!is_global_ipv6_address("fd00::1".parse().unwrap()));
    }

    /// Two sessions in a row on an unchanged network should not pay for two
    /// more STUN round trips.
    #[tokio::test]
    async fn a_second_probe_on_the_same_network_reuses_the_first() {
        let server = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let server_addr = server.local_addr().unwrap();
        let queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = queries.clone();
        let responder = tokio::spawn(async move {
            let mut packet = [0_u8; 256];
            loop {
                let Ok((_, source)) = server.recv_from(&mut packet).await else {
                    return;
                };
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let transaction_id: [u8; 12] = packet[8..20].try_into().unwrap();
                let _ = server
                    .send_to(&binding_response(transaction_id, source), source)
                    .await;
            }
        });

        forget_cached_probe();
        let options = ProbeOptions {
            // A fixed port keeps the cache key stable across the two runs, the
            // way a real session's preferred port does.
            port: 0,
            stun_servers: vec![server_addr.to_string()],
            success_target: Some(1),
            ..ProbeOptions::default()
        };

        let first = run_bound(options.clone()).await.unwrap();
        let port = first.report.listen_addr.port();
        assert_eq!(queries.load(std::sync::atomic::Ordering::Relaxed), 1);
        drop(first);

        // Rebinding the same port is what a repeat session does.
        let second = run_bound(ProbeOptions {
            port,
            ..options.clone()
        })
        .await
        .unwrap();
        assert_eq!(
            queries.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "the second probe was answered from the cache",
        );
        assert_eq!(second.report.nat, first_nat(&second));
        drop(second);

        // A different port describes a different mapping, so it must measure.
        forget_cached_probe();
        let third = run_bound(options).await.unwrap();
        assert_eq!(
            queries.load(std::sync::atomic::Ordering::Relaxed),
            2,
            "forgetting the cache forces a fresh measurement",
        );
        drop(third);
        responder.abort();
        forget_cached_probe();
    }

    fn first_nat(probe: &BoundProbe) -> NatProfile {
        probe.report.nat.clone()
    }

    /// Re-probing has to work while QUIC owns the socket, which means the
    /// magic socket must recognise a STUN response and route it aside instead
    /// of handing it to quinn as a malformed packet.
    #[tokio::test]
    async fn reprobes_through_the_socket_quic_is_using() {
        let server = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let server_addr = server.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let mut packet = [0_u8; 256];
            let (len, source) = server.recv_from(&mut packet).await.unwrap();
            assert!(len >= 20, "a binding request is at least a header");
            let transaction_id: [u8; 12] = packet[8..20].try_into().unwrap();
            server
                .send_to(&binding_response(transaction_id, source), source)
                .await
                .unwrap();
        });

        let identity = crate::identity::Identity::generate().unwrap();
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let _endpoint = crate::transport::host_endpoint(socket.clone(), &identity).unwrap();
        let local_port = socket.local_addr().unwrap().port();

        let report = tokio::time::timeout(
            Duration::from_secs(5),
            run_on_socket(
                &socket,
                &ProbeOptions {
                    stun_servers: vec![server_addr.to_string()],
                    success_target: Some(1),
                    ..ProbeOptions::default()
                },
            ),
        )
        .await
        .expect("the response reaches the probe rather than quinn")
        .unwrap();

        responder.await.unwrap();
        let mapped = report
            .observations
            .first()
            .and_then(|observation| observation.mapped_addr)
            .expect("the binding response was parsed");
        assert_eq!(
            mapped.port(),
            local_port,
            "the mapping belongs to the session's own port",
        );
    }

    /// A binding success carrying the source as XOR-MAPPED-ADDRESS.
    fn binding_response(transaction_id: [u8; 12], source: SocketAddr) -> Vec<u8> {
        let SocketAddr::V4(source) = source else {
            panic!("the test server only speaks IPv4");
        };
        let cookie = 0x2112_A442_u32;
        let mut response = vec![0_u8; 32];
        response[0..2].copy_from_slice(&0x0101_u16.to_be_bytes());
        response[2..4].copy_from_slice(&12_u16.to_be_bytes());
        response[4..8].copy_from_slice(&cookie.to_be_bytes());
        response[8..20].copy_from_slice(&transaction_id);
        response[20..22].copy_from_slice(&0x0020_u16.to_be_bytes());
        response[22..24].copy_from_slice(&8_u16.to_be_bytes());
        response[25] = 0x01;
        response[26..28].copy_from_slice(&(source.port() ^ (cookie >> 16) as u16).to_be_bytes());
        for (index, (octet, mask)) in source
            .ip()
            .octets()
            .iter()
            .zip(cookie.to_be_bytes())
            .enumerate()
        {
            response[28 + index] = octet ^ mask;
        }
        response
    }

    #[test]
    fn describes_candidates_by_kind_and_address() {
        assert_eq!(
            describe_candidates(&[
                Candidate {
                    kind: CandidateKind::Lan,
                    addr: SocketAddr::from(([192, 168, 1, 5], 25_585)),
                },
                Candidate {
                    kind: CandidateKind::Stun,
                    addr: SocketAddr::from(([203, 0, 113, 8], 3_139)),
                },
            ]),
            "lan=192.168.1.5:25585 stun=203.0.113.8:3139",
        );
        assert_eq!(describe_candidates(&[]), "");
    }

    #[test]
    fn filters_common_virtual_interfaces() {
        assert!(is_virtual_interface("docker0"));
        assert!(is_virtual_interface("br-31a4df"));
        assert!(is_virtual_interface("veth742f"));
        // Every tunnel on a Mac is called this, so both the mesh VPN and the
        // proxies people run alongside it land here. A probe that missed them
        // gave a peer four addresses of which three led nowhere.
        assert!(is_virtual_interface("utun0"));
        assert!(is_virtual_interface("utun3"));
        // Windows names an adapter after whatever installed it, so the
        // fragment has to survive the surrounding words.
        assert!(is_virtual_interface("VMware Network Adapter VMnet8"));
        assert!(is_virtual_interface("vEthernet (Default Switch)"));
        assert!(is_virtual_interface("VirtualBox Host-Only Network"));
        assert!(is_virtual_interface("TAP-Windows Adapter V9"));
        assert!(!is_virtual_interface("eth0"));
        assert!(!is_virtual_interface("wlan0"));
        assert!(!is_virtual_interface("en0"));
        assert!(!is_virtual_interface("Ethernet 2"));
        assert!(!is_virtual_interface("Wi-Fi"));
    }

    #[test]
    fn keeps_only_addresses_a_peer_on_this_network_could_use() {
        let public = SocketAddr::from(([203, 0, 113, 8], 25_585));
        for private in [[192, 168, 1, 5], [10, 0, 0, 2], [172, 16, 3, 4]] {
            assert!(is_own_lan_address(private.into(), &[public]));
        }
        // Carrier-grade space is somebody's real network, however awkward.
        assert!(is_own_lan_address([100, 89, 153, 113].into(), &[public]));

        // A machine with nothing in front of it: the internet agrees, so this
        // is where it really is.
        assert!(is_own_lan_address([203, 0, 113, 8].into(), &[public]));

        // What virtual adapters hand out. Globally routable, claimed by
        // nothing, and a probe timeout for every peer that is told about it.
        assert!(!is_own_lan_address([28, 0, 0, 1].into(), &[public]));
        assert!(!is_own_lan_address([198, 18, 0, 1].into(), &[public]));
    }

    #[test]
    fn candidate_list_respects_the_protocol_limit() {
        let interfaces: Vec<_> = (1..=20)
            .map(|last| IpAddr::V4(Ipv4Addr::new(192, 168, 1, last)))
            .collect();
        let mapped: Vec<_> = (1..=10)
            .map(|last| SocketAddr::from(([203, 0, 113, last], 40_000 + u16::from(last))))
            .collect();
        let candidates = collect_candidates(&interfaces, DEFAULT_UDP_PORT, &mapped, true);
        assert_eq!(candidates.len(), 12);
        assert_eq!(
            candidates
                .iter()
                .filter(|candidate| candidate.kind == CandidateKind::Lan)
                .count(),
            8
        );
        assert_eq!(
            candidates
                .iter()
                .filter(|candidate| candidate.kind == CandidateKind::Stun)
                .count(),
            4
        );
    }

    #[test]
    fn withholds_ipv6_candidates_when_the_socket_has_no_ipv6() {
        let interfaces = vec![
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            IpAddr::V6("2408:8207::1".parse().unwrap()),
        ];

        let offered = collect_candidates(&interfaces, DEFAULT_UDP_PORT, &[], true);
        assert!(
            offered
                .iter()
                .any(|candidate| candidate.kind == CandidateKind::Ip6)
        );

        // A peer that tries an address this socket cannot answer on pays a
        // full probe timeout for it, so it must not be advertised at all.
        let withheld = collect_candidates(&interfaces, DEFAULT_UDP_PORT, &[], false);
        assert!(
            !withheld
                .iter()
                .any(|candidate| candidate.kind == CandidateKind::Ip6)
        );
        assert!(
            withheld
                .iter()
                .any(|candidate| candidate.kind == CandidateKind::Lan)
        );
    }
}
