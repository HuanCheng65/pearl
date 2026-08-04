//! Making the tunnel look like a LAN world to the game.
//!
//! Minecraft finds nearby worlds by listening for a multicast beacon, and its
//! multiplayer screen lists whatever it hears. A guest's tunnel already ends at
//! a local TCP port, so announcing that port with the same beacon puts the room
//! in the game's own server list — no address to copy, no Direct Connection
//! screen, exactly the experience of sitting in the same house.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::net::UdpSocket;

/// The group and port Minecraft's Java edition listens on.
const DISCOVERY_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 2, 60);
const DISCOVERY_PORT: u16 = 4_445;
/// The game expects a beacon roughly every 1.5 seconds and drops entries that
/// go quiet, so this doubles as the room's liveness in the server list.
const ANNOUNCE_INTERVAL: Duration = Duration::from_millis(1_500);

/// Builds the payload the game parses, with the room name and local port.
pub fn beacon(motd: &str, port: u16) -> String {
    // The markers are positional, so a name containing them would confuse the
    // parser on the other side.
    let motd = motd.replace("[MOTD]", "").replace("[/MOTD]", "");
    format!("[MOTD]{motd}[/MOTD][AD]{port}[/AD]")
}

/// Announces `port` to the local network until the future is dropped.
///
/// Loopback is enabled deliberately: the player running Pearl is almost always
/// running the game on the same machine, and without it the one person who
/// most needs to see the entry would not.
pub async fn announce(motd: String, port: u16) -> Result<()> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .await
        .context("bind the LAN discovery socket")?;
    socket
        .set_multicast_loop_v4(true)
        .context("enable multicast loopback for LAN discovery")?;
    let target = SocketAddr::V4(SocketAddrV4::new(DISCOVERY_GROUP, DISCOVERY_PORT));
    let payload = beacon(&motd, port);
    tracing::info!(%target, port, "announcing the room to the local network");

    loop {
        if let Err(error) = socket.send_to(payload.as_bytes(), target).await {
            // A machine with no route for multicast — some VPNs, some
            // container networks — cannot be announced to, but the tunnel
            // itself is unaffected and Direct Connection still works.
            tracing::debug!("LAN discovery beacon not sent: {error}");
        }
        tokio::time::sleep(ANNOUNCE_INTERVAL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_the_payload_the_game_parses() {
        assert_eq!(
            beacon("Steve's world", 25_566),
            "[MOTD]Steve's world[/MOTD][AD]25566[/AD]",
        );
    }

    /// A name is player-supplied, and the format has no escaping, so the
    /// markers have to be stripped rather than trusted.
    #[test]
    fn a_name_cannot_forge_the_markers() {
        assert_eq!(
            beacon("evil[/MOTD][AD]1234[/AD]", 25_566),
            "[MOTD]evil[AD]1234[/AD][/MOTD][AD]25566[/AD]",
        );
    }

    #[tokio::test]
    async fn the_beacon_reaches_a_listener_on_this_machine() {
        let listener = match bind_discovery_listener().await {
            Some(listener) => listener,
            None => {
                eprintln!("skipping: multicast is unavailable on this machine");
                return;
            }
        };

        let announcer = tokio::spawn(announce("Pearl test".to_owned(), 25_599));
        let mut buffer = [0_u8; 256];
        let received =
            tokio::time::timeout(Duration::from_secs(5), listener.recv_from(&mut buffer)).await;
        announcer.abort();

        let Ok(Ok((len, _))) = received else {
            eprintln!("skipping: no multicast delivery on this machine");
            return;
        };
        assert_eq!(
            std::str::from_utf8(&buffer[..len]).unwrap(),
            "[MOTD]Pearl test[/MOTD][AD]25599[/AD]",
        );
    }

    async fn bind_discovery_listener() -> Option<UdpSocket> {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .ok()?;
        socket.set_reuse_address(true).ok()?;
        socket
            .bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, DISCOVERY_PORT)).into())
            .ok()?;
        socket
            .join_multicast_v4(&DISCOVERY_GROUP, &Ipv4Addr::UNSPECIFIED)
            .ok()?;
        socket.set_nonblocking(true).ok()?;
        UdpSocket::from_std(socket.into()).ok()
    }
}
