//! Asking the router to forward a port, instead of guessing what it did.
//!
//! Hole punching infers a NAT's behaviour from the outside. A port mapping
//! protocol asks it directly, and a router that answers turns the hardest NAT
//! case into no NAT at all. Only one side of a pair has to succeed: once
//! either end has an address the other can dial unprompted, the pair connects
//! and neither side has to guess anything.
//!
//! Three protocols do the same job. PCP (RFC 6887) supersedes NAT-PMP
//! (RFC 6886); UPnP IGD is unrelated, older, and still the only one some
//! routers speak. They are tried in that order and the first answer wins:
//! PCP and NAT-PMP cost one small UDP exchange against a gateway address we
//! already know, while UPnP starts with SSDP discovery and HTTP.
//!
//! This is the one traversal technique that needs no server anywhere, which
//! is why it is worth doing before anything cleverer.
//!
//! # Why the address is checked but the mapping is kept
//!
//! A mapping is only useful *as an address* if it was made by the NAT the
//! peer's packets actually arrive at. Behind two layers — a home router inside
//! a carrier NAT, which is the common case on mobile and on many Chinese ISPs
//! — the router happily grants a mapping on the middle network, and the
//! address it reports is one no peer can reach. Announcing it would cost every
//! peer a probe timeout for an address that can never answer. So where a
//! protocol reports the external address, it is compared against what STUN
//! saw, and where they disagree the address is not announced.
//!
//! The mapping itself is still worth holding, and is renewed either way. What
//! it buys there is not an address but a change in how the inner router
//! filters: a forwarded port takes packets from anyone, where the router would
//! otherwise admit only a source this socket had already sent to. Punching
//! against a peer whose ports cannot be predicted needs exactly that, and it is
//! what a DMZ host gets — except per port, so every machine on the LAN can hold
//! one at once instead of contending for the router's single DMZ slot. Whether
//! the carrier's NAT beyond it then forwards to the router is a separate
//! question this cannot answer, so it is a quiet improvement to the odds rather
//! than a path anything can announce.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU16;
use std::sync::LazyLock;
use std::time::Duration;

use crab_nat::{
    GatewayAddress, InternetProtocol, PortMapping, PortMappingOptions, PortMappingType,
};
use tokio::sync::{Mutex, watch};

/// How long the first probe waits before describing the network without a
/// forwarded port.
///
/// This sits in front of a room code appearing, so a router that is not going
/// to answer must not delay a player who would have connected fine without
/// one. Nothing is abandoned when it expires — the attempt carries on in the
/// background and the room is told if it lands.
const FIRST_REPORT: Duration = Duration::from_millis(1_000);

/// How long the attempt itself may take.
///
/// Answering quickly is not something a UPnP gateway does, and the reason is
/// in the protocol rather than in any one router. Discovery is a multicast
/// search carrying an MX header, and the spec has every device that hears it
/// wait a *random* interval between zero and MX seconds before replying, so
/// that a hundred devices on a segment do not answer at once. The search this
/// uses asks MX:3, so a perfectly healthy router may sit quiet for three
/// seconds by design. Only then come the description fetch and two SOAP calls
/// against the embedded web server of a home router.
///
/// A budget shaped around "nobody is home" therefore could not distinguish
/// that from "somebody is home and following the rules": a fully configured
/// router with all three protocols enabled reported nothing, every time. The
/// library's own default for discovery alone is ten seconds.
const ATTEMPT_BUDGET: Duration = Duration::from_secs(12);

/// How long to listen for replies to the multicast search, which is most of
/// the attempt: MX:3 plus room for a slow reply and the route to it.
const UPNP_SEARCH: Duration = Duration::from_secs(5);

/// How patiently to retry a PCP or NAT-PMP request.
///
/// The RFC default doubles from 250ms for up to nine retries, which is built
/// for keeping a mapping alive across a flaky link rather than for finding out
/// quickly that nobody is home. Two retries inside the budget is enough to
/// survive a dropped datagram on a LAN.
const GATEWAY_RETRIES: usize = 2;
const GATEWAY_FIRST_TIMEOUT: Duration = Duration::from_millis(200);

/// What to ask the gateway for. Routers clamp this down as they see fit, often
/// hard: an hour is common and two minutes is not unheard of, so what is asked
/// for says nothing about what has to be renewed.
const LIFETIME: Duration = Duration::from_secs(7_200);

/// The longest a mapping goes unchecked, whatever lease the gateway granted.
///
/// Renewing at half the lease is what the RFCs suggest and leaves room for a
/// retry, but on a long lease that alone would leave a rebooted router
/// undetected for half an hour. A gateway that restarts loses every mapping it
/// held while reporting nothing, and the room would go on advertising an
/// address that stopped working — the one failure mode where a peer waits out
/// a full probe timeout for an address that was fine when it was published.
const RENEW_CEILING: Duration = Duration::from_secs(600);

/// Never renew faster than this, however short a lease a gateway hands back.
const RENEW_FLOOR: Duration = Duration::from_secs(15);

/// Which protocol produced a mapping. Recorded so a field test can tell what
/// a given network actually supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    Pcp,
    NatPmp,
    Upnp,
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Pcp => "PCP",
            Self::NatPmp => "NAT-PMP",
            Self::Upnp => "UPnP IGD",
        })
    }
}

/// A port the gateway agreed to forward to this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mapped {
    pub external: SocketAddr,
    pub protocol: Protocol,
}

/// What a gateway said, before it is known whether it is worth anything.
///
/// Separate from [`Mapped`] so the asking and the checking can happen at
/// different times: the request needs nothing from STUN, so it runs alongside
/// it rather than after, and [`accept`] settles it once both have answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    pub external_port: u16,
    /// The external address the gateway claims, where the protocol reports one.
    pub reported: Option<IpAddr>,
    pub protocol: Protocol,
}

/// The mapping this process holds, and a way to hear when it changes.
///
/// One per process rather than one per probe: a mapping is a thing held on a
/// gateway, not a measurement to be repeated. Asking twice would leave the
/// first one to lapse on its own while a second lease ran beside it.
static HELD: LazyLock<Mutex<Option<Held>>> = LazyLock::new(|| Mutex::new(None));

struct Held {
    port: u16,
    grants: watch::Sender<Option<Grant>>,
}

/// Asks the gateway to forward `local_port` and keeps the mapping alive.
///
/// The first call talks to the gateway and leaves a task renewing whatever it
/// got; later calls for the same port return what that task currently holds,
/// without touching the network.
///
/// Returns `None` whenever no gateway answers, which is the ordinary case on a
/// network with no port mapping protocol enabled. Nothing here is an error
/// worth failing a session over.
pub async fn request(local_port: u16) -> Option<Grant> {
    let port = NonZeroU16::new(local_port)?;
    let mut held = HELD.lock().await;
    if let Some(existing) = held.as_ref()
        && existing.port == local_port
    {
        return *existing.grants.borrow();
    }

    let (grants, _) = watch::channel(None);
    let mut running = tokio::spawn(async move {
        match tokio::time::timeout(ATTEMPT_BUDGET, attempt(port)).await {
            Ok(grant) => grant,
            Err(_) => {
                tracing::debug!("no gateway answered a port mapping request in time");
                None
            }
        }
    });

    // Whatever arrived quickly goes into the first report. What did not is not
    // thrown away: a gateway is worth more than the wait, so the attempt runs
    // on and the room hears about it through the same channel that carries a
    // renewed or moved mapping.
    let settled = tokio::time::timeout(FIRST_REPORT, &mut running).await;
    let grant = match settled {
        Ok(joined) => {
            let grant = joined.unwrap_or_default();
            if grant.is_some() {
                let _ = grants.send(grant);
                tokio::spawn(renew_forever(port, grants.clone()));
            }
            grant
        }
        Err(_) => {
            let late = grants.clone();
            tokio::spawn(async move {
                let Ok(Some(grant)) = running.await else {
                    return;
                };
                tracing::info!(
                    "a gateway forwarded a port after the first probe; telling the room"
                );
                let _ = late.send(Some(grant));
                renew_forever(port, late).await;
            });
            None
        }
    };

    *held = Some(Held {
        port: local_port,
        grants,
    });
    grant
}

/// Hears about a mapping that changed or went away.
///
/// A new external port has to reach the room: peers were told the old one, and
/// nothing else in the session would notice.
pub async fn subscribe() -> watch::Receiver<Option<Grant>> {
    let held = HELD.lock().await;
    match held.as_ref() {
        Some(existing) => subscribe_to(&existing.grants),
        // Nothing has asked for a mapping yet. A receiver on a channel with no
        // sender never fires, which is the right behaviour for a caller
        // watching a mapping that does not exist.
        None => watch::channel(None).1,
    }
}

/// Subscribes, counting a grant that arrived before the subscription as news.
///
/// `changed()` reports only what is sent after a receiver exists, and a UPnP
/// grant almost never is. Discovery asks MX:3 and outlives the first report by
/// design, so the grant is sent on a channel nobody holds yet — the value lands
/// in it, the send reports no receivers, and a session subscribing a moment
/// later sees a quiet channel it will wait on forever. Whether that happens is
/// a race between a router's SSDP reply and a session reaching its main loop,
/// which is no way to decide whether a mapping gets used.
fn subscribe_to(grants: &watch::Sender<Option<Grant>>) -> watch::Receiver<Option<Grant>> {
    let mut receiver = grants.subscribe();
    let already_granted = receiver.borrow().is_some();
    if already_granted {
        receiver.mark_changed();
    }
    receiver
}

/// Holds the mapping open for as long as the process wants it.
///
/// Two things end a mapping early and neither announces itself. A lease runs
/// out — routers routinely clamp two hours down to one, and some to minutes —
/// and a gateway restarts, losing every mapping it held. Both leave the room
/// advertising an address that has stopped working, which is worse than never
/// having had one: a peer spends a full probe timeout on it before falling
/// back to anything else.
async fn renew_forever(port: NonZeroU16, grants: watch::Sender<Option<Grant>>) {
    let mut mapping: Option<PortMapping> = None;

    loop {
        let remaining = mapping.as_ref().map(|held| {
            held.expiration()
                .saturating_duration_since(std::time::Instant::now())
        });
        tokio::time::sleep(renew_delay(remaining)).await;
        if grants.is_closed() {
            return;
        }

        let epoch_before = mapping.as_ref().map(PortMapping::gateway_epoch);
        let kept = match mapping.as_mut() {
            Some(held) => held.renew().await.is_ok(),
            None => false,
        };
        if !kept {
            // Either nothing renewable was held, or the gateway refused.
            // Asking again covers both, and covers a gateway that quietly
            // forgot the mapping without ever saying so.
            mapping = gateway_protocols(port).await;
        }

        let grant = match mapping.as_ref() {
            Some(held) => {
                if epoch_before.is_some_and(|before| held.gateway_epoch() < before) {
                    // RFC 6886 §3.6: an epoch that went backwards means the
                    // gateway restarted and took every mapping with it. The
                    // renewal above already replaced ours; saying so is what
                    // explains an address that changed under a live room.
                    tracing::info!("the gateway restarted, so the port mapping was made again");
                }
                Some(grant_of(held))
            }
            // No PCP or NAT-PMP. The mapping in hand may have come from UPnP,
            // which has no renewal here, so ask for the whole thing again.
            // Nothing waits on a renewal, so it gets the full budget: cutting
            // it short is what would drop a mapping that was still there.
            None => tokio::time::timeout(ATTEMPT_BUDGET, attempt(port))
                .await
                .ok()
                .flatten(),
        };

        grants.send_if_modified(|current| {
            let changed =
                current.map(|held| held.external_port) != grant.map(|held| held.external_port);
            if changed {
                match grant {
                    Some(grant) => tracing::info!(
                        protocol = %grant.protocol,
                        port = grant.external_port,
                        "the forwarded port changed",
                    ),
                    None => tracing::info!("the gateway stopped forwarding a port"),
                }
            }
            *current = grant;
            changed
        });
    }
}

async fn attempt(port: NonZeroU16) -> Option<Grant> {
    // Run against both families at once. They are unrelated protocols talking
    // to possibly different devices, and a network with neither is the common
    // case — trying them in turn would make the budget the sum of two silences
    // instead of the longer one.
    let (gateway, upnp) = tokio::join!(gateway_protocols(port), upnp(port));

    // PCP and NAT-PMP win ties. Where a router speaks both, they cost one UDP
    // exchange against UPnP's discovery, description fetch and SOAP call, and
    // they report a lease and an epoch, which is what makes a mapping keepable
    // rather than merely obtained.
    if let Some(mapping) = gateway {
        return Some(grant_of(&mapping));
    }
    match upnp {
        Ok((external_port, reported)) => Some(Grant {
            external_port,
            reported: Some(IpAddr::V4(reported)),
            protocol: Protocol::Upnp,
        }),
        Err(error) => {
            tracing::debug!(%error, "no UPnP mapping");
            None
        }
    }
}

/// PCP and NAT-PMP share a request and differ only in the reply, so one
/// exchange against the default gateway tries both.
///
/// Hands back the mapping rather than just its address: it carries the lease
/// and the gateway's epoch, which is what the keeper needs to hold it open.
async fn gateway_protocols(port: NonZeroU16) -> Option<PortMapping> {
    let (gateway, local) = gateway_and_local_address()?;
    match PortMapping::new(
        gateway,
        IpAddr::V4(local),
        InternetProtocol::Udp,
        port,
        PortMappingOptions {
            external_port: Some(port),
            lifetime_seconds: Some(LIFETIME.as_secs() as u32),
            timeout_config: Some(crab_nat::TimeoutConfig {
                initial_timeout: GATEWAY_FIRST_TIMEOUT,
                max_retries: GATEWAY_RETRIES,
                max_retry_timeout: Some(FIRST_REPORT),
            }),
        },
    )
    .await
    {
        Ok(mapping) => Some(mapping),
        Err(error) => {
            tracing::debug!(%error, "no PCP or NAT-PMP mapping");
            None
        }
    }
}

/// How long to leave a mapping alone before renewing it.
///
/// Half the lease is what the RFCs suggest and leaves room for a retry before
/// it lapses. The ceiling is not about the lease at all — it bounds how long a
/// restarted gateway can go unnoticed. The floor keeps a gateway that hands
/// back a very short lease from turning this into a busy loop.
fn renew_delay(remaining: Option<Duration>) -> Duration {
    match remaining {
        Some(remaining) => (remaining / 2).clamp(RENEW_FLOOR, RENEW_CEILING),
        // Nothing renewable is held, so there is no lease to pace against.
        None => RENEW_CEILING,
    }
}

fn grant_of(mapping: &PortMapping) -> Grant {
    let (protocol, reported) = match mapping.mapping_type() {
        PortMappingType::Pcp { external_ip, .. } => (Protocol::Pcp, Some(external_ip)),
        PortMappingType::NatPmp => (Protocol::NatPmp, None),
    };
    Grant {
        external_port: mapping.external_port().get(),
        reported,
        protocol,
    }
}

/// Asks the gateway for the port this socket is already on, and settles for
/// another only if it will not give that one.
///
/// Asking for "whichever port you like" was what this did, and a router with
/// UPnP switched on refused it outright: error 728, no ports available, from a
/// home gateway with nothing else mapped. That is the answer of a device that
/// does not really implement reserving a port, not of one that has run out —
/// the same device grants an explicit request. Asking for a specific port also
/// happens to be what is wanted here: the default UDP port is fixed precisely
/// so that a forward keeps working across restarts, and a port drawn at random
/// each session throws that away.
///
/// The lease is asked for and then given up on. A gateway that will only make
/// a mapping permanent is worth taking up on it — a mapping that has to be
/// cleaned up later beats none at all — but the timed one is tried first,
/// because it tidies after itself if this process never gets to.
async fn upnp_map(
    gateway: &igd_next::aio::Gateway<igd_next::aio::tokio::Tokio>,
    local_addr: SocketAddr,
    port: NonZeroU16,
) -> io::Result<u16> {
    const PROTOCOL: igd_next::PortMappingProtocol = igd_next::PortMappingProtocol::UDP;
    const LEASES: [u32; 2] = [LIFETIME.as_secs() as u32, 0];
    let mut refused = Vec::new();

    for lease in LEASES {
        match gateway
            .add_port(PROTOCOL, port.get(), local_addr, lease, "Pearl")
            .await
        {
            Ok(()) => {
                tracing::debug!(
                    port = port.get(),
                    lease,
                    "the gateway forwarded the port asked for"
                );
                return Ok(port.get());
            }
            Err(error) => refused.push(format!("port {port} for {lease}s: {error}")),
        }
    }

    // Whatever it will give, rather than nothing. Once only: this call retries
    // internally, up to twenty times on a gateway without AddAnyPortMapping,
    // and a second pass would double that to express a lease preference worth
    // far less than having a mapping at all.
    match gateway.add_any_port(PROTOCOL, local_addr, 0, "Pearl").await {
        Ok(external) => {
            tracing::debug!(external, "the gateway forwarded a port of its own choosing");
            Ok(external)
        }
        Err(error) => {
            refused.push(format!("any port: {error}"));
            Err(io::Error::other(refused.join("; ")))
        }
    }
}

async fn upnp(port: NonZeroU16) -> io::Result<(u16, Ipv4Addr)> {
    let gateway = igd_next::aio::tokio::search_gateway(igd_next::SearchOptions {
        timeout: Some(UPNP_SEARCH),
        ..igd_next::SearchOptions::default()
    })
    .await
    .map_err(io::Error::other)?;

    let local = local_ipv4_towards(gateway.addr.ip())
        .ok_or_else(|| io::Error::other("no local IPv4 address on the gateway's network"))?;
    let external_port = upnp_map(&gateway, SocketAddr::from((local, port.get())), port).await?;
    let reported = gateway.get_external_ip().await.map_err(io::Error::other)?;

    match reported {
        IpAddr::V4(address) => Ok((external_port, address)),
        IpAddr::V6(_) => Err(io::Error::other(
            "gateway reported an IPv6 external address",
        )),
    }
}

/// What a grant turned out to be worth, once STUN had its say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The mapping is on the NAT a peer's packets arrive at, so the address
    /// can be announced and dialled.
    Reachable(Mapped),
    /// The gateway forwarded a port on a middle network. No peer can dial the
    /// address, so none is announced, but the mapping still opens that port to
    /// unknown sources on the inner NAT — see the module note.
    Inner(Protocol),
    /// Nothing came back that can be reasoned about either way.
    Nothing,
}

/// Decides what a granted mapping is good for.
///
/// `public_ip` is what STUN observed for this socket. It is both the address a
/// candidate would be built from — NAT-PMP reports none, and the others agree
/// with it — and the check that the mapping sits on the outermost NAT.
pub fn accept(grant: Grant, public_ip: Option<Ipv4Addr>) -> Verdict {
    let Grant {
        external_port,
        reported,
        protocol,
    } = grant;
    let Some(public_ip) = public_ip else {
        // Without a STUN observation there is no address to build and nothing
        // to check one against. Which NAT this landed on is unknown, so it is
        // not worth claiming anything about it in either direction.
        tracing::debug!(%protocol, "a mapping was granted but this socket has no public address");
        return Verdict::Nothing;
    };

    if let Some(reported) = reported
        && reported != IpAddr::V4(public_ip)
    {
        // The gateway forwarded a port on a network that is not the one the
        // internet sees this machine on, so peers cannot dial it. The mapping
        // is left in place regardless: it still tells the inner router to admit
        // whoever turns up on that port, which is what punching needs from it.
        tracing::info!(
            %protocol,
            %reported,
            %public_ip,
            "a port mapping was made behind another NAT: holding the port open, announcing nothing"
        );
        return Verdict::Inner(protocol);
    }

    let external = SocketAddr::from((public_ip, external_port));
    tracing::info!(%protocol, %external, "the gateway forwarded a port");
    Verdict::Reachable(Mapped { external, protocol })
}

/// The default gateway, and the local address that reaches it.
fn gateway_and_local_address() -> Option<(GatewayAddress, Ipv4Addr)> {
    let gateway = netdev::get_default_gateway().ok()?;
    let address = gateway.ipv4.first().copied()?;
    Some((
        GatewayAddress::IpV4(address),
        local_ipv4_towards(IpAddr::V4(address))?,
    ))
}

/// This machine's address on the gateway's own network.
///
/// Not the default route's address, which is what this used to ask for. A VPN
/// or a proxy that takes over the default route leaves that pointing at an
/// address the router has never heard of — on a Mac running both, the answer
/// was a carrier-grade address belonging to a mesh VPN. A gateway asked to
/// forward a port to something that is not on its network refuses, and one
/// did, with the code for a mapping that belongs to a different client. That
/// reads as somebody else holding the port rather than as us naming the wrong
/// machine, which is why it took a field run to spot.
///
/// Asking the kernel which source address it would use to reach the gateway
/// gets the answer routing already has, on every platform, and a connected UDP
/// socket settles that without sending anything.
fn local_ipv4_towards(gateway: IpAddr) -> Option<Ipv4Addr> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((gateway, 1)).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(address) if !address.is_unspecified() => Some(address),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBLIC: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 8);

    fn grant(reported: Option<IpAddr>, protocol: Protocol) -> Grant {
        Grant {
            external_port: 41_000,
            reported,
            protocol,
        }
    }

    #[test]
    fn a_mapping_the_internet_agrees_with_is_announced() {
        let Verdict::Reachable(mapped) =
            accept(grant(Some(IpAddr::V4(PUBLIC)), Protocol::Pcp), Some(PUBLIC))
        else {
            panic!("the gateway and STUN name the same address");
        };
        assert_eq!(mapped.external, SocketAddr::from((PUBLIC, 41_000)));
        assert_eq!(mapped.protocol, Protocol::Pcp);
    }

    #[test]
    fn a_mapping_on_a_middle_network_is_kept_without_being_announced() {
        // A home router inside a carrier NAT grants the mapping and reports
        // its own WAN address, which is in the carrier's private space. No
        // peer can send anything there, so announcing it would only cost every
        // peer a probe timeout — but the router now admits any source on that
        // port, which is the whole difficulty of punching through it.
        let inner = IpAddr::V4(Ipv4Addr::new(100, 64, 3, 9));
        assert_eq!(
            accept(grant(Some(inner), Protocol::Upnp), Some(PUBLIC)),
            Verdict::Inner(Protocol::Upnp)
        );
    }

    #[test]
    fn nat_pmp_is_trusted_because_it_reports_no_address_to_check() {
        // NAT-PMP's reply carries no external address, so the only address
        // available is the one STUN saw. A double NAT slips through here; PCP
        // and UPnP are the ones that can catch it.
        let Verdict::Reachable(mapped) = accept(grant(None, Protocol::NatPmp), Some(PUBLIC)) else {
            panic!("a mapping with nothing to contradict it");
        };
        assert_eq!(mapped.external, SocketAddr::from((PUBLIC, 41_000)));
    }

    #[test]
    fn a_lease_is_renewed_at_half_of_it_and_checked_regardless() {
        // A short lease is paced against itself, leaving as long again to
        // notice a refusal and try before it lapses.
        assert_eq!(
            renew_delay(Some(Duration::from_secs(600))),
            Duration::from_secs(300)
        );

        // Anything longer is paced against the ceiling instead. Half of the
        // hour a router typically grants would leave a restarted gateway
        // undetected for thirty minutes, and a renewal is one datagram to a
        // device on the same LAN, so there is nothing to save by waiting.
        assert_eq!(renew_delay(Some(Duration::from_secs(3_600))), RENEW_CEILING);

        // A gateway handing back seconds must not turn this into a busy loop.
        assert_eq!(renew_delay(Some(Duration::from_secs(2))), RENEW_FLOOR);
        assert_eq!(renew_delay(Some(Duration::ZERO)), RENEW_FLOOR);

        // Nothing renewable in hand: still check, on the ceiling, because the
        // mapping may have come from UPnP or the gateway may have come back.
        assert_eq!(renew_delay(None), RENEW_CEILING);
    }

    #[tokio::test]
    async fn watching_a_mapping_nobody_holds_never_fires() {
        // A session started before anything asked for a mapping subscribes to
        // a channel with no sender. It must report closed rather than deliver
        // a spurious change, or the session loop would spin re-probing.
        let mut watcher = subscribe().await;
        assert!(watcher.changed().await.is_err());
    }

    #[tokio::test]
    async fn a_grant_that_landed_before_anyone_watched_still_reaches_them() {
        // The ordinary case for UPnP rather than a corner: discovery takes
        // longer than the first report waits, so the grant is sent while no
        // receiver exists. It has to count as news to whoever subscribes next,
        // or the room goes on describing a network it already has a mapping on.
        let (sender, _) = watch::channel(Some(grant(None, Protocol::Upnp)));
        let mut watcher = subscribe_to(&sender);
        assert!(watcher.changed().await.is_ok());
        assert_eq!(
            watcher
                .borrow()
                .expect("the grant already in hand")
                .protocol,
            Protocol::Upnp
        );
    }

    #[tokio::test]
    async fn an_empty_channel_still_leaves_a_watcher_waiting() {
        // Nothing has been granted, so there is nothing to re-probe for.
        // Waking here would spin the session loop against a gateway that never
        // answered.
        let (sender, _) = watch::channel(None);
        let mut watcher = subscribe_to(&sender);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), watcher.changed())
                .await
                .is_err()
        );
    }

    #[test]
    fn a_mapping_is_useless_without_a_public_address() {
        // No address to announce, and no way to tell which NAT it landed on,
        // so it cannot be credited with opening a port either.
        assert_eq!(
            accept(grant(None, Protocol::NatPmp), None),
            Verdict::Nothing
        );
    }

    #[test]
    fn the_attempt_outlives_the_wait_for_it() {
        // A discovery search asks MX:3, and the spec has a device wait a
        // random interval up to that before answering. A budget shorter than
        // MX cannot tell a router that is following the rules from a network
        // with no router at all, which is exactly what a fully configured
        // gateway reporting nothing turned out to be.
        assert!(
            UPNP_SEARCH >= Duration::from_secs(3),
            "{UPNP_SEARCH:?} gives up before a conforming gateway has to answer",
        );
        // The search is only the first of four exchanges, so the whole attempt
        // has to have room left after it.
        assert!(ATTEMPT_BUDGET > UPNP_SEARCH * 2);
        // And none of that may sit in front of a room code. Nothing is lost by
        // reporting early: a late grant reaches the room over the same channel
        // that carries a renewed or moved one.
        assert!(FIRST_REPORT * 3 < UPNP_SEARCH);
    }
}
