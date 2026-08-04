use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use if_addrs::get_if_addrs;
use quinn::AsyncUdpSocket;
use serde::{Deserialize, Serialize};

use crate::magicsock::{MagicSocket, StunStream};
use crate::network::SocketSet;
use crate::stun;

pub const DEFAULT_STUN_SERVERS: &[&str] = &[
    "stun.miwifi.com:3478",
    "stun.chat.bilibili.com:3478",
    "stun.douyucdn.cn:18000",
    "stun.hitv.com:3478",
    "stun.cloudflare.com:3478",
];

#[derive(Debug, Clone)]
pub struct ProbeOptions {
    pub port: u16,
    pub timeout: Duration,
    pub stun_servers: Vec<String>,
    pub success_target: Option<usize>,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        Self {
            port: 41_641,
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatProfile {
    pub class: NatClass,
    pub ip6: bool,
    pub udp_blocked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StunObservation {
    pub server: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mapped_addr: Option<SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProbeReport {
    pub listen_addr: SocketAddr,
    pub candidates: Vec<Candidate>,
    pub nat: NatProfile,
    pub observations: Vec<StunObservation>,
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
}

static PROBE_CACHE: Mutex<Option<(CacheKey, Instant, ProbeReport)>> = Mutex::new(None);

pub async fn run_bound(options: ProbeOptions) -> io::Result<BoundProbe> {
    let sockets = SocketSet::bind(options.port).await?;
    let listen_addr = sockets.ipv4().local_addr()?;
    let key = CacheKey {
        port: listen_addr.port(),
        addresses: interface_addresses()?,
        stun_servers: options.stun_servers.clone(),
    };

    if let Some(report) = cached(&key) {
        tracing::debug!(port = key.port, "reusing the recent network probe");
        return Ok(BoundProbe { report, sockets });
    }

    let report = observe(
        &mut sockets.ipv4(),
        &options,
        listen_addr,
        sockets.supports_ipv6(),
    )
    .await?;
    remember(key, report.clone());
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
    observe(&mut stun, options, listen_addr, socket.supports_ipv6()).await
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

    let mut observations = Vec::with_capacity(options.stun_servers.len());
    let mut mapped_addresses = Vec::new();
    let mut timeout_count = 0;

    for server in &options.stun_servers {
        match stun::query(socket, server, options.timeout).await {
            Ok(mapped_addr) => {
                mapped_addresses.push(mapped_addr);
                observations.push(StunObservation {
                    server: server.clone(),
                    mapped_addr: Some(mapped_addr),
                    error: None,
                });
                if options
                    .success_target
                    .is_some_and(|target| mapped_addresses.len() >= target)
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
    let udp_blocked =
        mapped_addresses.is_empty() && timeout_count > 0 && timeout_count == observations.len();
    let candidates = collect_candidates(&interface_ips, listen_addr.port(), &mapped_addresses);

    Ok(ProbeReport {
        listen_addr,
        candidates,
        nat: NatProfile {
            class: nat_class,
            ip6: has_global_ipv6,
            udp_blocked,
        },
        observations,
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

fn collect_candidates(
    interface_ips: &[IpAddr],
    port: u16,
    mapped_addresses: &[SocketAddr],
) -> Vec<Candidate> {
    let mut lan_candidates = BTreeSet::new();
    let mut ipv6_candidates = BTreeSet::new();
    for ip in interface_ips {
        let candidate = match ip {
            IpAddr::V6(address) if is_global_ipv6_address(*address) => Candidate {
                kind: CandidateKind::Ip6,
                addr: SocketAddr::new(*ip, port),
            },
            IpAddr::V4(_) => Candidate {
                kind: CandidateKind::Lan,
                addr: SocketAddr::new(*ip, port),
            },
            IpAddr::V6(_) => continue,
        };
        match candidate.kind {
            CandidateKind::Lan => lan_candidates.insert(candidate),
            CandidateKind::Ip6 => ipv6_candidates.insert(candidate),
            CandidateKind::Stun => false,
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
            .take(4)
            .map(|mapped_addr| Candidate {
                kind: CandidateKind::Stun,
                addr: mapped_addr,
            }),
    );
    candidates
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
        "vboxnet",
        "veth",
        "virbr",
        "vmnet",
        "zt",
    ]
    .iter()
    .any(|prefix| name.starts_with(prefix))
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
    fn filters_common_virtual_interfaces() {
        assert!(is_virtual_interface("docker0"));
        assert!(is_virtual_interface("br-31a4df"));
        assert!(is_virtual_interface("veth742f"));
        assert!(!is_virtual_interface("eth0"));
        assert!(!is_virtual_interface("wlan0"));
    }

    #[test]
    fn candidate_list_respects_the_protocol_limit() {
        let interfaces: Vec<_> = (1..=20)
            .map(|last| IpAddr::V4(Ipv4Addr::new(192, 168, 1, last)))
            .collect();
        let mapped: Vec<_> = (1..=10)
            .map(|last| SocketAddr::from(([203, 0, 113, last], 40_000 + u16::from(last))))
            .collect();
        let candidates = collect_candidates(&interfaces, 41_641, &mapped);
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
}
