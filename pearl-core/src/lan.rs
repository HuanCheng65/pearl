//! Making the tunnel look like a LAN world to the game, and hearing when the
//! game opens one of its own.
//!
//! Minecraft's multiplayer screen fills itself from a UDP socket bound to port
//! 4445 that has also joined a multicast group. Pearl speaks both halves of
//! that conversation: a guest announces its tunnel so the room appears in the
//! list, and a host listens for the game's own announcement so it learns the
//! port of a world opened to LAN without anyone typing it in.
//!
//! What goes over the wire carries only a port. The address the game puts in
//! its list is the *source address of the packet*, and that is the whole
//! reason the announcement is a unicast datagram to loopback rather than the
//! multicast one the game itself sends. A multicast beacon leaves through
//! whichever interface the routing table picks for the group, which on a
//! machine running a VPN or a proxy in tunnel mode is the tunnel adapter — so
//! the game would list an address like 28.0.0.1 and hand it to a proxy bound
//! to loopback, which never answers there. Sending to 127.0.0.1 makes the
//! source address the one thing on this path that cannot come out wrong.
//!
//! Nothing is multicast for the same reason. Announcing the room to the rest
//! of the LAN would put it in the server list of every machine on it, and the
//! guest proxy answers none of them: an entry that is visible and unusable is
//! worse than no entry. Letting another machine in is a decision about who may
//! use the tunnel, and it has to bind the proxy there as well, so it belongs
//! with that decision rather than here.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use if_addrs::get_if_addrs;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// The group and port Minecraft's Java edition listens on.
const DISCOVERY_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 2, 60);
const DISCOVERY_PORT: u16 = 4_445;
/// The game expects a beacon roughly every 1.5 seconds and drops entries that
/// go quiet, so this doubles as the room's liveness in the server list.
const ANNOUNCE_INTERVAL: Duration = Duration::from_millis(1_500);
/// Larger than any beacon the game sends; a world name is the only part of it
/// that varies in length.
const BEACON_MAX: usize = 1_024;

/// How long a world may go unannounced before it counts as closed.
///
/// The game repeats its beacon every 1.5 seconds for as long as the world is
/// open, so this is several missed announcements rather than a close call, and
/// a world that is merely slow to be scheduled is not forgotten under load.
const WORLD_FORGOTTEN_AFTER: Duration = Duration::from_secs(10);

/// What Pearl adds to a beacon of its own.
///
/// The game's parser finds its two markers by index and never reads past
/// `[/AD]`, so a token after that is invisible to it. It is not invisible to
/// Pearl, and that is the point: a host listening for a world must not adopt
/// the tunnel a guest on the same machine is announcing. Doing so would
/// forward a tunnel into a tunnel, and the room would be shown a world that is
/// really just the way back to another room.
const PEARL_MARK: &str = "[PEARL]";

/// What a beacon says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Beacon<'a> {
    /// The world's name, as the game shows it in its own server list.
    pub motd: &'a str,
    pub port: u16,
    /// Announced by Pearl rather than by a game.
    pub from_pearl: bool,
}

/// Builds the payload the game parses, with the room name and local port.
pub fn beacon(motd: &str, port: u16) -> String {
    // Every marker is positional, the port one included. Older versions of the
    // game take the *first* `[AD]` in the payload, which a room name is free to
    // contain — so leaving it in lets a name decide which port the guest's game
    // connects to, and an innocent name with brackets in it simply breaks.
    let motd = motd
        .replace("[MOTD]", "")
        .replace("[/MOTD]", "")
        .replace("[AD]", "")
        .replace("[/AD]", "");
    format!("[MOTD]{motd}[/MOTD][AD]{port}[/AD]{PEARL_MARK}")
}

/// Reads a beacon back.
///
/// Everything after the name is looked for after the name ends, the way the
/// game does it, so a world called `[AD]25565[/AD]` cannot redirect anybody and
/// a world called `[PEARL]` cannot pass itself off as Pearl's own.
pub fn parse_beacon(payload: &str) -> Option<Beacon<'_>> {
    let close = payload.find("[/MOTD]")?;
    let motd = between(&payload[..close + "[/MOTD]".len()], "[MOTD]", "[/MOTD]")?;
    let after_name = &payload[close..];
    let port: u16 = between(after_name, "[AD]", "[/AD]")?.parse().ok()?;
    let after_port = after_name.find("[/AD]")? + "[/AD]".len();
    (port != 0).then_some(Beacon {
        motd,
        port,
        from_pearl: after_name[after_port..].contains(PEARL_MARK),
    })
}

fn between<'a>(text: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = text.find(open)? + open.len();
    let end = text[start..].find(close)? + start;
    Some(&text[start..end])
}

/// Announces `port` to the game on this machine until the future is dropped.
pub async fn announce(motd: String, port: u16) -> Result<()> {
    announce_on(motd, port, DISCOVERY_PORT).await
}

async fn announce_on(motd: String, port: u16, discovery_port: u16) -> Result<()> {
    // Bound to loopback rather than to the wildcard address: the source
    // address is what the game will try to connect to, and this is the only
    // way to state it outright instead of leaving it to the routing table.
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .context("bind the LAN discovery socket")?;
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, discovery_port));
    let payload = beacon(&motd, port);
    tracing::info!(%target, port, "announcing the room to the game");

    loop {
        if let Err(error) = socket.send_to(payload.as_bytes(), target).await {
            // Nothing holds 4445 until the multiplayer screen has been opened
            // once, and the room is reachable through Direct Connection the
            // whole time regardless, so a beacon that goes nowhere is not
            // worth raising.
            tracing::debug!("LAN discovery beacon not sent: {error}");
        }
        tokio::time::sleep(ANNOUNCE_INTERVAL).await;
    }
}

/// A world the game has opened to the local network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanWorld {
    /// The world's name, as the game puts it in its own server list.
    pub motd: String,
    /// Where a tunnel has to forward to reach it.
    pub address: SocketAddr,
}

/// Watches for a world opened to LAN, reporting it whenever it changes.
///
/// This is how a host learns the port without a launcher: the game announces
/// it, every 1.5 seconds, for as long as the world is open. Nothing here needs
/// a log path, so it works whichever launcher started the game, and it does
/// not rest on the wording of a log line that changes between game versions.
///
/// A multicast beacon is delivered to every socket that joined the group, so
/// watching does not take the game's own announcement away from other players
/// on the LAN. The unicast announcement Pearl sends is the opposite — one
/// datagram reaches one socket — which is why a host watches and a guest
/// announces, and why nothing should do both on one machine.
pub fn discover() -> Result<(watch::Receiver<Option<LanWorld>>, JoinHandle<()>)> {
    let socket = bind_discovery_socket()?;
    let (sender, receiver) = watch::channel(None);
    let handle = tokio::spawn(async move {
        if let Err(error) = watch_for_worlds(socket, &sender).await {
            tracing::warn!("stopped watching for a world opened to LAN: {error:#}");
        }
    });
    Ok((receiver, handle))
}

async fn watch_for_worlds(
    socket: UdpSocket,
    sender: &watch::Sender<Option<LanWorld>>,
) -> Result<()> {
    let mut local = LocalAddresses::new();
    let mut buffer = [0_u8; BEACON_MAX];

    loop {
        let received = tokio::time::timeout(WORLD_FORGOTTEN_AFTER, socket.recv_from(&mut buffer));
        let (len, from) = match received.await {
            Ok(received) => received.context("read a LAN discovery beacon")?,
            // The game announces an open world every 1.5 seconds, so this much
            // silence means it closed. Forgetting it is what stops the tunnel
            // going on offering a port nothing is listening on any more, which
            // reached a guest as a bare connection refused.
            Err(_) => {
                if sender.borrow().is_some() {
                    tracing::info!("the game stopped announcing its world");
                    let _ = sender.send(None);
                }
                if sender.is_closed() {
                    return Ok(());
                }
                continue;
            }
        };
        // Anything else on this port is somebody else's protocol, not an
        // error: the port is shared by design.
        let Ok(payload) = std::str::from_utf8(&buffer[..len]) else {
            continue;
        };
        let Some(beacon) = parse_beacon(payload) else {
            continue;
        };
        if beacon.from_pearl {
            // A guest on this machine announcing its tunnel. Forwarding to it
            // would put a tunnel at the end of a tunnel.
            continue;
        }
        // A world on another machine is somebody else's world. It is reachable
        // — the source address is the way to it — but a player who opened Pearl
        // to share their own world does not want their housemate's adopted
        // instead, and with two of them announcing the last beacon would win
        // every 1.5 seconds. Reaching a game on another machine is a thing to
        // be asked for, not to be guessed at.
        if !local.contains(from.ip()) {
            continue;
        }
        let world = LanWorld {
            motd: beacon.motd.to_owned(),
            // The game listens on every address, loopback among them. Which
            // interface its own multicast went out of says nothing about where
            // it is — under a VPN that is the tunnel adapter, an address that
            // works only for as long as the VPN is up.
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, beacon.port)),
        };
        if sender.borrow().as_ref() != Some(&world) {
            tracing::info!(
                address = %world.address,
                motd = %world.motd,
                "the game opened a world to the local network",
            );
            let _ = sender.send(Some(world));
        }
        // A dropped receiver means the session is over.
        if sender.is_closed() {
            return Ok(());
        }
    }
}

/// The machine's own addresses, rechecked when something unfamiliar turns up.
///
/// An address can appear long after a session starts — a VPN coming up, a
/// hotspot, a container network — and a beacon arriving from one of those is
/// this machine's, not a stranger's. Rechecking is what stops the newly
/// forwarded interface from looking foreign; the interval is what stops a
/// housemate's game, announcing every 1.5 seconds, from turning that into a
/// poll of the machine's interfaces.
struct LocalAddresses {
    known: BTreeSet<IpAddr>,
    checked: Instant,
}

const ADDRESS_RECHECK: Duration = Duration::from_secs(5);

impl LocalAddresses {
    fn new() -> Self {
        Self {
            known: local_addresses(),
            checked: Instant::now(),
        }
    }

    fn contains(&mut self, address: IpAddr) -> bool {
        if address.is_loopback() || self.known.contains(&address) {
            return true;
        }
        if self.checked.elapsed() < ADDRESS_RECHECK {
            return false;
        }
        self.known = local_addresses();
        self.checked = Instant::now();
        self.known.contains(&address)
    }
}

/// Binds the port the game announces on, alongside whoever else holds it.
///
/// The game binds 4445 as well — it is how its own multiplayer screen hears
/// about other people's worlds — so the port has to be shared, and
/// `SO_REUSEADDR` is what allows that. `SO_REUSEPORT` is deliberately not
/// asked for: where it exists the kernel then spreads unicast datagrams across
/// the sockets holding the port, and the announcement Pearl sends to the game
/// would start landing in Pearl instead.
fn bind_discovery_socket() -> Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .context("create the LAN discovery socket")?;
    socket
        .set_reuse_address(true)
        .context("share the LAN discovery port")?;
    socket
        .bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, DISCOVERY_PORT)).into())
        .context("bind the LAN discovery port")?;
    join_discovery_group(&socket)?;
    socket
        .set_nonblocking(true)
        .context("make the LAN discovery socket non-blocking")?;
    UdpSocket::from_std(socket.into()).context("register the LAN discovery socket")
}

/// Joins the group on every interface rather than letting the kernel pick one.
///
/// Which interface a group is joined on decides which interfaces its traffic
/// is accepted from, and left to itself the kernel picks by the routing table
/// — the same table a VPN takes over. The game's beacon leaves through
/// whatever the game's own routing chose, and the two need not agree, so every
/// interface is joined instead of guessing. Interfaces that refuse are passed
/// over: a bridge with no carrier is not a failure here.
fn join_discovery_group(socket: &Socket) -> Result<()> {
    let mut joined = 0;
    for address in interface_ipv4() {
        if socket.join_multicast_v4(&DISCOVERY_GROUP, &address).is_ok() {
            joined += 1;
        }
    }
    if joined == 0 {
        socket
            .join_multicast_v4(&DISCOVERY_GROUP, &Ipv4Addr::UNSPECIFIED)
            .context("join the LAN discovery group")?;
    }
    Ok(())
}

/// Every IPv4 address on the machine, deduplicated.
///
/// Virtual interfaces are kept, unlike when candidates are collected: a world
/// announced from behind a proxy's tunnel adapter is still a world, and the
/// cost of joining a group on an interface nothing arrives on is nothing.
fn interface_ipv4() -> BTreeSet<Ipv4Addr> {
    let Ok(interfaces) = get_if_addrs() else {
        return BTreeSet::new();
    };
    interfaces
        .into_iter()
        .filter_map(|interface| match interface.ip() {
            IpAddr::V4(address) => Some(address),
            IpAddr::V6(_) => None,
        })
        .collect()
}

fn local_addresses() -> BTreeSet<IpAddr> {
    let Ok(interfaces) = get_if_addrs() else {
        return BTreeSet::new();
    };
    interfaces
        .into_iter()
        .map(|interface| interface.ip())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the game sends: the same two markers and nothing after them.
    ///
    /// Pearl's own `beacon` adds its mark, which is exactly what these tests
    /// need to be free of — a beacon carrying it is a tunnel, not a world.
    fn game_beacon(motd: &str, port: u16) -> String {
        format!("[MOTD]{motd}[/MOTD][AD]{port}[/AD]")
    }

    #[test]
    fn builds_the_payload_the_game_parses() {
        assert_eq!(
            beacon("Steve's world", 25_566),
            "[MOTD]Steve's world[/MOTD][AD]25566[/AD][PEARL]",
        );
    }

    /// A name is player-supplied, and the format has no escaping, so every
    /// marker has to be stripped rather than trusted — the port's included.
    #[test]
    fn a_name_cannot_forge_the_markers() {
        assert_eq!(
            beacon("evil[/MOTD][AD]1234[/AD]", 25_566),
            // The markers go; the text between them is just part of the name.
            "[MOTD]evil1234[/MOTD][AD]25566[/AD][PEARL]",
        );
    }

    #[test]
    fn reads_back_what_it_wrote() {
        let payload = beacon("Steve's world", 25_566);
        assert_eq!(
            parse_beacon(&payload),
            Some(Beacon {
                motd: "Steve's world",
                port: 25_566,
                from_pearl: true,
            }),
        );
    }

    #[test]
    fn a_beacon_from_the_game_is_not_one_of_pearls() {
        let payload = game_beacon("Steve's world", 25_566);
        assert_eq!(
            parse_beacon(&payload),
            Some(Beacon {
                motd: "Steve's world",
                port: 25_566,
                from_pearl: false,
            }),
        );
    }

    /// Two parsers read this payload, and only one of them is Pearl's.
    ///
    /// Pearl looks for the port after the name ends, so a port inside a name
    /// can never fool it. The game is the payload's real consumer, and older
    /// versions take the *first* `[AD]` in it — which is why the name has to
    /// arrive carrying none. A room name is chosen by one player and acted on
    /// by their friends' games; it must not be able to say where those games
    /// connect.
    #[test]
    fn a_name_cannot_redirect_the_port() {
        let payload = beacon("evil[/MOTD][AD]1234[/AD]", 25_566);
        assert_eq!(
            parse_beacon(&payload).map(|beacon| beacon.port),
            Some(25_566),
            "the port has to be the one after the name, not the one inside it",
        );
        assert_eq!(
            payload.matches("[AD]").count(),
            1,
            "the game takes the first one it finds: {payload}",
        );
    }

    /// Pearl's mark is looked for after the port ends, for the same reason the
    /// port is looked for after the name ends: a world can be called anything.
    #[test]
    fn a_name_cannot_pass_a_world_off_as_pearls() {
        let payload = game_beacon("[PEARL]", 25_566);
        assert_eq!(
            parse_beacon(&payload).map(|beacon| beacon.from_pearl),
            Some(false),
            "a world named after the mark is still a world",
        );
    }

    #[test]
    fn ignores_what_is_not_a_beacon() {
        assert_eq!(parse_beacon("hello"), None);
        assert_eq!(parse_beacon("[MOTD]no port[/MOTD]"), None);
        assert_eq!(parse_beacon("[MOTD]bad[/MOTD][AD]nonsense[/AD]"), None);
        assert_eq!(parse_beacon("[MOTD]zero[/MOTD][AD]0[/AD]"), None);
    }

    /// The address the game will try is the source address of the datagram,
    /// so the announcement has to arrive from loopback and no other address.
    #[tokio::test]
    async fn the_announcement_arrives_from_loopback() {
        let game = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let discovery_port = game.local_addr().unwrap().port();

        let announcer = tokio::spawn(announce_on(
            "Steve's world".to_owned(),
            25_566,
            discovery_port,
        ));
        let mut buffer = [0_u8; BEACON_MAX];
        let (len, from) = tokio::time::timeout(Duration::from_secs(5), game.recv_from(&mut buffer))
            .await
            .expect("the beacon should arrive")
            .unwrap();
        announcer.abort();

        assert_eq!(from.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(
            std::str::from_utf8(&buffer[..len]).unwrap(),
            "[MOTD]Steve's world[/MOTD][AD]25566[/AD][PEARL]",
        );
    }

    /// Starts a watcher on an ephemeral loopback port and returns where to
    /// send to it, so a test can play the part of whatever is announcing.
    async fn watcher() -> (
        SocketAddr,
        watch::Receiver<Option<LanWorld>>,
        tokio::task::JoinHandle<()>,
    ) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let watched = socket.local_addr().unwrap();
        let (sender, receiver) = watch::channel(None);
        let handle = tokio::spawn(async move {
            let _ = watch_for_worlds(socket, &sender).await;
        });
        (watched, receiver, handle)
    }

    #[tokio::test]
    async fn a_world_on_this_machine_is_reached_over_loopback() {
        let (watched, mut worlds, handle) = watcher().await;

        let game = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        game.send_to(game_beacon("Steve's world", 25_566).as_bytes(), watched)
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(5), worlds.changed())
            .await
            .expect("the world should be reported")
            .unwrap();
        handle.abort();

        assert_eq!(
            *worlds.borrow(),
            Some(LanWorld {
                motd: "Steve's world".to_owned(),
                address: SocketAddr::from((Ipv4Addr::LOCALHOST, 25_566)),
            }),
        );
    }

    /// A guest on this machine announces its tunnel on the same port the game
    /// announces worlds on. Adopting it would put a tunnel at the end of a
    /// tunnel, and the room would be shown a world that is really the way back
    /// to another room.
    #[tokio::test]
    async fn a_tunnel_pearl_announced_is_not_a_world() {
        let (watched, mut worlds, handle) = watcher().await;

        let guest = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        guest
            .send_to(beacon("Steve 的房间", 25_566).as_bytes(), watched)
            .await
            .unwrap();

        let reported = tokio::time::timeout(Duration::from_millis(400), worlds.changed()).await;
        handle.abort();
        assert!(
            reported.is_err(),
            "Pearl's own announcement must not be reported as a world, got {:?}",
            *worlds.borrow(),
        );
    }

    /// An address that appeared after the watcher started — a VPN coming up —
    /// is this machine's, not a stranger's, so an unfamiliar one is rechecked
    /// rather than taken at face value.
    #[test]
    fn an_unfamiliar_address_is_rechecked_against_the_machine() {
        let mut local = LocalAddresses {
            known: BTreeSet::new(),
            checked: Instant::now(),
        };
        let stranger = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
        assert!(!local.contains(stranger), "the recheck is not due yet");

        local.checked = Instant::now() - ADDRESS_RECHECK;
        assert!(
            !local.contains(stranger),
            "a recheck reads the real interfaces, and this address is on none of them",
        );
        // Loopback needs no interface list to be recognised as this machine's.
        assert!(local.contains(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    /// Exercises the real port and the real group, the way the game announces
    /// a world. Ignored by default because it binds 4445, which a running game
    /// holds, and because a machine with no route for multicast has nothing to
    /// deliver: `cargo test -p pearl-core -- --ignored hears_a_multicast`.
    #[tokio::test]
    #[ignore = "binds the discovery port a running game holds"]
    async fn hears_a_multicast_beacon_the_way_the_game_sends_one() {
        let (mut worlds, handle) = discover().expect("the discovery port should bind");

        let game = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        game.set_multicast_loop_v4(true).unwrap();
        let group = SocketAddr::from((DISCOVERY_GROUP, DISCOVERY_PORT));
        let payload = game_beacon("Steve's world", 25_566);
        let heard = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                game.send_to(payload.as_bytes(), group).await.unwrap();
                if tokio::time::timeout(Duration::from_millis(500), worlds.changed())
                    .await
                    .is_ok()
                {
                    return;
                }
            }
        })
        .await;
        handle.abort();
        heard.expect("the beacon should be heard on the real discovery port");

        let world = worlds.borrow().clone().expect("a world should be reported");
        assert_eq!(world.motd, "Steve's world");
        assert_eq!(
            world.address,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 25_566)),
            "a beacon from this machine has to come back as loopback whichever \
             interface the game's own multicast left through",
        );
    }
}
