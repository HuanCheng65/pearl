use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use if_addrs::get_if_addrs;
use serde::{Deserialize, Serialize};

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

pub async fn run_bound(options: ProbeOptions) -> io::Result<BoundProbe> {
    let sockets = SocketSet::bind(options.port).await?;
    let listen_addr = sockets.ipv4().local_addr()?;
    let interface_ips = interface_addresses()?;
    let has_global_ipv6 = sockets.supports_ipv6() && interface_ips.iter().any(is_global_ipv6);

    let mut observations = Vec::with_capacity(options.stun_servers.len());
    let mut mapped_addresses = Vec::new();
    let mut timeout_count = 0;

    for server in options.stun_servers {
        match stun::query(sockets.ipv4(), &server, options.timeout).await {
            Ok(mapped_addr) => {
                mapped_addresses.push(mapped_addr);
                observations.push(StunObservation {
                    server,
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
                    server,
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

    Ok(BoundProbe {
        report: ProbeReport {
            listen_addr,
            candidates,
            nat: NatProfile {
                class: nat_class,
                ip6: has_global_ipv6,
                udp_blocked,
            },
            observations,
        },
        sockets,
    })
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
