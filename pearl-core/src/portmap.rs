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
use std::sync::{Arc, LazyLock};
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

/// How long to leave a mapping whose lease the gateway never told us about.
///
/// UPnP grants without saying what it granted, so there is no lease to pace
/// against — and a router is free to clamp the two hours asked for down to a
/// couple of minutes. Waiting out the ceiling would then leave the room
/// advertising a mapping that lapsed several minutes ago. Checking is one
/// request to a device on the same network, so doing it often costs nothing
/// worth weighing against that.
const RENEW_UNKNOWN_LEASE: Duration = Duration::from_secs(60);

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
    /// The port that was asked for.
    ///
    /// Kept beside the one that was given because a gateway may forward a
    /// different port from the one this socket sends on, and what that is worth
    /// depends entirely on which NAT it happened at. On the outermost one it
    /// costs nothing: peers dial whatever port is announced. On an inner one it
    /// costs everything, because the only thing such a mapping was ever going
    /// to do is admit strangers to the port this socket is already using.
    pub internal_port: u16,
    /// The external address the gateway claims, where the protocol reports one.
    pub reported: Option<IpAddr>,
    pub protocol: Protocol,
}

impl Grant {
    /// Whether the gateway forwarded the port that was asked for.
    fn forwards_our_port(&self) -> bool {
        self.external_port == self.internal_port
    }
}

/// What the description on a mapping says, so a later run can recognise its own.
const DESCRIPTION: &str = "Pearl";

/// The mapping this process holds, and a way to hear when it changes.
///
/// One per process rather than one per probe: a mapping is a thing held on a
/// gateway, not a measurement to be repeated. Asking twice would leave the
/// first one to lapse on its own while a second lease ran beside it.
static HELD: LazyLock<Mutex<Option<Held>>> = LazyLock::new(|| Mutex::new(None));

struct Held {
    port: u16,
    grants: watch::Sender<Option<Grant>>,
    keeping: Arc<Mutex<Keeping>>,
}

/// The mapping in hand, and whether anything is still allowed to hold one.
///
/// Shared between the renewal task and [`release`], because the two race: a
/// renewal in flight when the session ends would put back the mapping that was
/// just taken down, and there would be nothing left to take it down again.
#[derive(Default)]
struct Keeping {
    keeper: Option<Keeper>,
    released: bool,
}

type UpnpGateway = igd_next::aio::Gateway<igd_next::aio::tokio::Tokio>;

/// What it takes to undo a mapping.
///
/// A mapping outlives the process that made it, and by a long way: the lease
/// asked for is two hours, and the fallback for a gateway that refuses leases
/// asks for a permanent one. A router left holding those goes on forwarding a
/// port to a machine that stopped listening — and worse, to the address that
/// machine had at the time, which the next DHCP lease may have moved. The next
/// run then asks for the same port and is told 718, by a mapping it made
/// itself.
enum Keeper {
    /// UPnP hands back nothing to hold, so the gateway and the port it gave are
    /// what has to be kept.
    Upnp {
        gateway: Box<UpnpGateway>,
        external_port: u16,
    },
    /// PCP and NAT-PMP hand back a mapping that knows how to delete itself.
    Gateway(Box<PortMapping>),
}

impl Keeper {
    async fn release(self) {
        match self {
            Self::Upnp {
                gateway,
                external_port,
            } => match gateway
                .remove_port(igd_next::PortMappingProtocol::UDP, external_port)
                .await
            {
                Ok(()) => tracing::info!(port = external_port, "took the forwarded port back down"),
                Err(error) => {
                    tracing::debug!(%error, port = external_port, "the gateway kept the mapping");
                }
            },
            Self::Gateway(mapping) => {
                let port = mapping.external_port().get();
                match mapping.try_drop().await {
                    Ok(()) => tracing::info!(port, "took the forwarded port back down"),
                    Err((error, _)) => {
                        tracing::debug!(%error, port, "the gateway kept the mapping");
                    }
                }
            }
        }
    }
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
    if let Some(existing) = held.as_ref() {
        if existing.port == local_port {
            return *existing.grants.borrow();
        }
        // A different port than last time. Replacing the record alone would not
        // end the old renewal: it holds its own clone of the sender and its own
        // handle on the mapping, so it would go on holding a gateway to a port
        // nothing listens on for as long as this process lives, with nothing
        // left able to reach it.
        tracing::debug!(
            was = existing.port,
            now = local_port,
            "the socket moved to another port; giving up the old forward"
        );
        give_up(existing).await;
    }

    let (grants, _) = watch::channel(None);
    let keeping: Arc<Mutex<Keeping>> = Arc::default();
    let mut running = tokio::spawn(async move {
        match tokio::time::timeout(ATTEMPT_BUDGET, attempt(port, true)).await {
            Ok(made) => made,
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
            let grant = take_hold(joined.unwrap_or_default(), &keeping).await;
            if grant.is_some() {
                let _ = grants.send(grant);
                tokio::spawn(renew_forever(port, grants.clone(), keeping.clone()));
            }
            grant
        }
        Err(_) => {
            let late = grants.clone();
            let keeping = keeping.clone();
            tokio::spawn(async move {
                let made = running.await.ok().flatten();
                let Some(grant) = take_hold(made, &keeping).await else {
                    return;
                };
                tracing::info!(
                    "a gateway forwarded a port after the first probe; telling the room"
                );
                let _ = late.send(Some(grant));
                renew_forever(port, late, keeping).await;
            });
            None
        }
    };

    *held = Some(Held {
        port: local_port,
        grants,
        keeping,
    });
    grant
}

/// Puts a mapping into the shared slot, or undoes it if it arrived too late.
///
/// A gateway that answers slowly can land a mapping after the session that
/// wanted it has already gone. Keeping it would leave exactly the mapping
/// [`release`] exists to prevent, on the one path where nothing is left to
/// notice.
async fn take_hold(made: Option<(Grant, Keeper)>, keeping: &Mutex<Keeping>) -> Option<Grant> {
    let (grant, keeper) = made?;
    let mut held = keeping.lock().await;
    if held.released {
        drop(held);
        tracing::debug!("a mapping arrived after it was given up; taking it back down");
        keeper.release().await;
        return None;
    }
    held.keeper = Some(keeper);
    Some(grant)
}

/// Takes down whatever mapping this process holds, and stops it coming back.
///
/// Nothing else does this. A lease is two hours and the fallback for a gateway
/// that will not do leases is permanent, so without this every run leaves the
/// router forwarding a port at the address this machine had at the time. The
/// next run asks for that port and the gateway refuses it — 718, conflict with
/// a mapping it made itself, possibly on a machine that is now switched off.
pub async fn release() {
    let taken = HELD.lock().await.take();
    if let Some(existing) = taken {
        give_up(&existing).await;
    }
}

/// Stops the renewal task and hands the mapping back to the gateway.
///
/// Order matters. The flag goes up first, because a renewal already awake would
/// otherwise remake the mapping a moment after it was taken down — and by then
/// nothing is left holding a handle to take it down a second time.
async fn give_up(held: &Held) {
    let mut keeping = held.keeping.lock().await;
    keeping.released = true;
    let Some(keeper) = keeping.keeper.take() else {
        return;
    };
    drop(keeping);
    keeper.release().await;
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
async fn renew_forever(
    port: NonZeroU16,
    grants: watch::Sender<Option<Grant>>,
    keeping: Arc<Mutex<Keeping>>,
) {
    loop {
        let remaining = match &keeping.lock().await.keeper {
            Some(Keeper::Gateway(held)) => Some(
                held.expiration()
                    .saturating_duration_since(std::time::Instant::now()),
            ),
            _ => None,
        };
        tokio::time::sleep(renew_delay(remaining)).await;
        if grants.is_closed() {
            return;
        }

        let renewed = {
            let mut held = keeping.lock().await;
            if held.released {
                // The session gave the mapping up while this was asleep. Making
                // another now is how a released port comes back from the dead.
                return;
            }

            // Only PCP and NAT-PMP can be renewed in place. Where that works it
            // is one datagram, so it is tried before anything is asked again.
            let epoch_before = match &held.keeper {
                Some(Keeper::Gateway(mapping)) => Some(mapping.gateway_epoch()),
                _ => None,
            };
            let kept = match &mut held.keeper {
                Some(Keeper::Gateway(mapping)) => mapping.renew().await.is_ok(),
                _ => false,
            };
            match (&held.keeper, kept) {
                (Some(Keeper::Gateway(mapping)), true) => {
                    if epoch_before.is_some_and(|before| mapping.gateway_epoch() < before) {
                        // RFC 6886 §3.6: an epoch that went backwards means the
                        // gateway restarted and took every mapping with it. The
                        // renewal above already replaced ours; saying so is what
                        // explains an address that changed under a live room.
                        tracing::info!("the gateway restarted, so the port mapping was made again");
                    }
                    Some(grant_of(mapping).await)
                }
                _ => None,
            }
        };

        // Either nothing renewable was held, or the gateway refused. Asking for
        // the whole thing again covers both, and covers a gateway that quietly
        // forgot the mapping without ever saying so. Nothing waits on a renewal,
        // so it gets the full budget: cutting it short is what would drop a
        // mapping that was still there.
        let grant = match renewed {
            Some(grant) => Some(grant),
            None => {
                let made = tokio::time::timeout(ATTEMPT_BUDGET, attempt(port, false))
                    .await
                    .ok()
                    .flatten();
                take_hold(made, &keeping).await
            }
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

async fn attempt(port: NonZeroU16, tidy: bool) -> Option<(Grant, Keeper)> {
    // Run against both families at once. They are unrelated protocols talking
    // to possibly different devices, and a network with neither is the common
    // case — trying them in turn would make the budget the sum of two silences
    // instead of the longer one.
    let (gateway, upnp) = tokio::join!(gateway_protocols(port), upnp(port, tidy));

    // PCP and NAT-PMP win ties. Where a router speaks both, they cost one UDP
    // exchange against UPnP's discovery, description fetch and SOAP call, and
    // they report a lease and an epoch, which is what makes a mapping keepable
    // rather than merely obtained.
    if let Some(mapping) = gateway {
        // Both families were asked at once, so a UPnP mapping may have been
        // made as well. Nothing would renew it and nothing would remove it, so
        // it goes back now rather than sitting on the router for two hours.
        if let Ok((_, spare)) = upnp {
            tracing::debug!("two protocols both forwarded a port; keeping the renewable one");
            spare.release().await;
        }
        let grant = grant_of(&mapping).await;
        return Some((grant, Keeper::Gateway(Box::new(mapping))));
    }
    match upnp {
        Ok(made) => Some(made),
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
        // No lease to pace against, which is not the same as no mapping to
        // watch: a UPnP grant never reports one.
        None => RENEW_UNKNOWN_LEASE,
    }
}

async fn grant_of(mapping: &PortMapping) -> Grant {
    let (protocol, reported) = match mapping.mapping_type() {
        PortMappingType::Pcp { external_ip, .. } => (Protocol::Pcp, Some(external_ip)),
        PortMappingType::NatPmp => (Protocol::NatPmp, natpmp_external_address(mapping).await),
    };
    Grant {
        external_port: mapping.external_port().get(),
        internal_port: mapping.internal_port().get(),
        reported,
        protocol,
    }
}

/// Asks a NAT-PMP gateway what address it forwards from.
///
/// The reply to a mapping request carries no address, so for a long time this
/// was the one protocol whose grants could not be checked against what STUN
/// saw — and that check is the only thing standing between a room and an
/// address no peer can reach. A router inside a carrier NAT grants the mapping
/// happily; without an address to compare, its grant read as reachable, and the
/// candidate built from it was this machine's public IP wearing a port from the
/// middle network. Nothing is there. Every peer pays a probe timeout for it.
///
/// The protocol had the answer all along: RFC 6886 §3.2, opcode 0, the same
/// one-datagram exchange against the same gateway that granted the mapping.
async fn natpmp_external_address(mapping: &PortMapping) -> Option<IpAddr> {
    match crab_nat::natpmp::external_address(
        mapping.gateway(),
        Some(crab_nat::TimeoutConfig {
            initial_timeout: GATEWAY_FIRST_TIMEOUT,
            max_retries: GATEWAY_RETRIES,
            max_retry_timeout: Some(FIRST_REPORT),
        }),
    )
    .await
    {
        Ok(address) => Some(IpAddr::V4(address)),
        Err(error) => {
            // Back to where this started: a grant with nothing to contradict it.
            tracing::debug!(%error, "NAT-PMP forwarded a port but would not name its address");
            None
        }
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
            .add_port(PROTOCOL, port.get(), local_addr, lease, DESCRIPTION)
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
            Err(error) => {
                // Logged as it happens, not only when everything fails. A rung
                // that is survived is the interesting one: 718 followed by a
                // success on the next rung is a conflicting mapping this
                // program very likely left behind itself, and that reads as an
                // ordinary success unless the refusal was written down.
                tracing::debug!(%error, port = port.get(), lease, "the gateway refused a port");
                refused.push(format!("port {port} for {lease}s: {error}"));
            }
        }
    }

    // Whatever it will give, rather than nothing. Once only: this call retries
    // internally, up to twenty times on a gateway without AddAnyPortMapping,
    // and a second pass would double that to express a lease preference worth
    // far less than having a mapping at all.
    match gateway
        .add_any_port(PROTOCOL, local_addr, 0, DESCRIPTION)
        .await
    {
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

async fn upnp(port: NonZeroU16, tidy: bool) -> io::Result<(Grant, Keeper)> {
    let gateway = igd_next::aio::tokio::search_gateway(igd_next::SearchOptions {
        timeout: Some(UPNP_SEARCH),
        ..igd_next::SearchOptions::default()
    })
    .await
    .map_err(io::Error::other)?;

    let local = local_ipv4_towards(gateway.addr.ip())
        .ok_or_else(|| io::Error::other("no local IPv4 address on the gateway's network"))?;
    if tidy {
        clear_stale(&gateway, local).await;
    }
    let external_port = upnp_map(&gateway, SocketAddr::from((local, port.get())), port).await?;
    let reported = gateway.get_external_ip().await.map_err(io::Error::other)?;
    let IpAddr::V4(reported) = reported else {
        return Err(io::Error::other(
            "gateway reported an IPv6 external address",
        ));
    };

    Ok((
        Grant {
            external_port,
            internal_port: port.get(),
            reported: Some(IpAddr::V4(reported)),
            protocol: Protocol::Upnp,
        },
        Keeper::Upnp {
            gateway: Box::new(gateway),
            external_port,
        },
    ))
}

/// How far down the gateway's table to look for mappings left over from before.
///
/// The table is read one entry at a time, so this is a bound on SOAP calls
/// against a home router's web server rather than on anything interesting. A
/// household with more than this many forwards has bigger things going on.
const MAX_MAPPING_SCAN: u32 = 64;

/// Removes forwards an earlier run of this program left behind.
///
/// Only the ones pointing at this machine. An entry with the same description
/// on another address belongs to somebody else's copy of Pearl on the same
/// network, very likely running right now, and taking it down would cut off
/// their session — two machines would spend the evening deleting each other's
/// mappings. Saying so is more useful anyway, because it is also the reason the
/// gateway is about to refuse the port.
async fn clear_stale(gateway: &UpnpGateway, local: Ipv4Addr) {
    // Read the whole table before touching it. Entries are addressed by index,
    // and removing one renumbers everything after it.
    let mut ours = Vec::new();
    for index in 0..MAX_MAPPING_SCAN {
        let Ok(entry) = gateway.get_generic_port_mapping_entry(index).await else {
            // The end of the table, or a gateway that will not list it. Either
            // way there is nothing more to read.
            break;
        };
        if entry.port_mapping_description != DESCRIPTION
            || entry.protocol != igd_next::PortMappingProtocol::UDP
        {
            continue;
        }
        if entry.internal_client == local.to_string() {
            ours.push(entry.external_port);
        } else {
            tracing::info!(
                port = entry.external_port,
                client = %entry.internal_client,
                "another machine on this network holds a forwarded port from Pearl",
            );
        }
    }

    for external_port in ours {
        match gateway
            .remove_port(igd_next::PortMappingProtocol::UDP, external_port)
            .await
        {
            Ok(()) => tracing::info!(
                port = external_port,
                "removed a forwarded port left behind by an earlier run"
            ),
            Err(error) => tracing::debug!(
                %error,
                port = external_port,
                "could not remove a forwarded port left behind by an earlier run"
            ),
        }
    }
}

/// What a grant turned out to be worth, once STUN had its say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The mapping is on the NAT a peer's packets arrive at, so the address
    /// can be announced and dialled.
    Reachable(Mapped),
    /// The gateway forwarded a port on a middle network, and it is the port
    /// this socket sends on. No peer can dial the address, so none is
    /// announced, but the mapping still opens that port to unknown sources on
    /// the inner NAT — see the module note.
    Inner(Protocol),
    /// The gateway forwarded a port on a middle network, and not the one this
    /// socket sends on. Neither an address nor an opening: nothing arrives at
    /// a port nothing sends from.
    Misplaced(Protocol),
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
        ..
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
        // internet sees this machine on, so peers cannot dial it. Whether the
        // mapping is worth anything at all now turns on which port it is: the
        // only thing it can still do is admit strangers to the port this socket
        // is already sending from, and it cannot do that for any other port.
        if !grant.forwards_our_port() {
            tracing::info!(
                %protocol,
                %reported,
                given = external_port,
                asked = grant.internal_port,
                "a port mapping was made behind another NAT, on a port nothing sends from"
            );
            return Verdict::Misplaced(protocol);
        }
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
            internal_port: 41_000,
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
    fn a_middle_network_mapping_on_the_wrong_port_does_nothing_at_all() {
        // The fallback for a gateway that refuses the port asked for is to take
        // whichever it offers. On the outermost NAT that costs nothing — peers
        // dial whatever is announced. Here there is no address to announce, and
        // the one thing left for the mapping to do is admit strangers to the
        // port this socket sends on. It is not on that port.
        let inner = IpAddr::V4(Ipv4Addr::new(100, 64, 3, 9));
        let elsewhere = Grant {
            external_port: 41_001,
            ..grant(Some(inner), Protocol::Upnp)
        };
        assert_eq!(
            accept(elsewhere, Some(PUBLIC)),
            Verdict::Misplaced(Protocol::Upnp)
        );
    }

    #[test]
    fn a_reachable_mapping_may_sit_on_any_port_it_likes() {
        // The mirror of the case above: once the address is one peers can dial,
        // which port the gateway chose stops mattering, because the port they
        // are told to dial is the one it chose.
        let moved = Grant {
            external_port: 41_001,
            ..grant(Some(IpAddr::V4(PUBLIC)), Protocol::Upnp)
        };
        let Verdict::Reachable(mapped) = accept(moved, Some(PUBLIC)) else {
            panic!("a gateway's own choice of port is still reachable");
        };
        assert_eq!(mapped.external, SocketAddr::from((PUBLIC, 41_001)));
    }

    #[test]
    fn nat_pmp_is_trusted_because_it_reports_no_address_to_check() {
        // A gateway that granted a mapping and then would not answer the
        // address request — the one case left where NAT-PMP reports nothing.
        // There is no second opinion to weigh, so the address STUN saw stands,
        // and a double NAT still slips through here.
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
        assert_eq!(
            renew_delay(None),
            RENEW_UNKNOWN_LEASE,
            "a gateway that clamps a lease it never reports must still be caught",
        );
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

    #[tokio::test]
    async fn giving_up_a_mapping_stops_it_being_made_again() {
        // The renewal task and this share the slot, and the renewal wakes on
        // its own schedule. Without the flag, one that was already awake would
        // put the mapping straight back a moment after it was handed in, and
        // the handle that could have taken it down again is gone by then.
        let (grants, _) = watch::channel(None);
        let held = Held {
            port: 25_585,
            grants,
            keeping: Arc::default(),
        };
        give_up(&held).await;
        assert!(held.keeping.lock().await.released);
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
