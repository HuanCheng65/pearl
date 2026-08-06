use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use quinn::{Connection, RecvStream, SendStream, VarInt};
use tokio::io::{AsyncWriteExt, copy};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::gamelog::MinecraftTarget;
use crate::relay::{self, PeerServices, STREAM_MINECRAFT, STREAM_RELAY};

const STREAM_ERROR: VarInt = VarInt::from_u32(1);

pub async fn bind_guest_listener(address: SocketAddr) -> Result<TcpListener> {
    TcpListener::bind(address)
        .await
        .with_context(|| format!("bind local TCP proxy at {address}"))
}

pub async fn run_host_proxy(
    connection: Connection,
    minecraft: MinecraftTarget,
    services: Option<PeerServices>,
) -> Result<()> {
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            biased;

            stream = connection.accept_bi() => {
                let (send, recv) = match stream {
                    Ok(stream) => stream,
                    Err(error) => return connection_close_result(error),
                };
                let minecraft = minecraft.clone();
                let services = services.clone();
                streams.spawn(serve_stream(send, recv, Some(minecraft), services));
            }
            datagram = connection.read_datagram(), if services.is_some() => {
                match datagram {
                    Ok(datagram) => relay::handle_datagram(
                        services.as_ref().expect("guarded by the branch condition"),
                        &datagram,
                    ),
                    Err(error) => return connection_close_result(error),
                }
            }
            completed = streams.join_next(), if !streams.is_empty() => {
                if let Some(result) = completed {
                    handle_stream_completion(result, "host")?;
                }
            }
        }
    }
}

pub async fn run_guest_proxy(
    connection: Connection,
    listener: TcpListener,
    services: Option<PeerServices>,
) -> Result<()> {
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            biased;

            closed = connection.closed() => {
                return connection_close_result(closed);
            }
            accepted = listener.accept() => {
                let (tcp, _) = accepted.context("accept local Minecraft connection")?;
                let connection = connection.clone();
                streams.spawn(async move {
                    let (mut send, recv) = connection.open_bi().await.context("open QUIC tunnel stream")?;
                    send.write_all(&[STREAM_MINECRAFT]).await.context("tag a tunnel stream")?;
                    tracing::debug!("bridging a local Minecraft connection to the host");
                    bridge(tcp, send, recv).await
                });
            }
            // A guest accepts streams too: the node carrying a forwarded path
            // opens one to tell it about the route.
            stream = connection.accept_bi(), if services.is_some() => {
                let (send, recv) = match stream {
                    Ok(stream) => stream,
                    Err(error) => return connection_close_result(error),
                };
                streams.spawn(serve_stream(send, recv, None, services.clone()));
            }
            datagram = connection.read_datagram(), if services.is_some() => {
                match datagram {
                    Ok(datagram) => relay::handle_datagram(
                        services.as_ref().expect("guarded by the branch condition"),
                        &datagram,
                    ),
                    Err(error) => return connection_close_result(error),
                }
            }
            completed = streams.join_next(), if !streams.is_empty() => {
                if let Some(result) = completed {
                    handle_stream_completion(result, "guest")?;
                }
            }
        }
    }
}

/// Reads the byte that says what a stream is for, then serves it.
///
/// One connection carries both the game and the forwarding this node does for
/// others, so the tag is the first thing on every stream.
/// How long a guest's stream waits for a world to be opened before giving up.
///
/// Longer than a player waits at the multiplayer screen before clicking
/// something else, and far longer than the game's own connection timeout, so a
/// stream is only ever abandoned once whoever opened it has stopped caring.
const WORLD_WAIT: Duration = Duration::from_secs(30);

async fn serve_stream(
    mut send: SendStream,
    mut recv: RecvStream,
    minecraft: Option<MinecraftTarget>,
    services: Option<PeerServices>,
) -> Result<()> {
    let mut tag = [0_u8; 1];
    recv.read_exact(&mut tag)
        .await
        .context("read what a stream is for")?;
    match (tag[0], minecraft, services) {
        (STREAM_MINECRAFT, Some(mut minecraft), _) => {
            // A guest can be in the room before the world is opened, so the
            // stream waits for a port rather than failing on one that is not
            // known yet — but not forever. The game's own server list pings
            // this every few seconds while a player looks at it, and each ping
            // is a stream; waiting without a bound held every one of them open
            // against the connection's stream limit until the world appeared,
            // at which point sixty-four abandoned pings dialled the game at
            // once. Whoever is still waiting when a world does open opens
            // another stream, because their client is still pinging.
            let address = match timeout(WORLD_WAIT, minecraft.resolve()).await {
                Ok(address) => address?,
                Err(_) => {
                    let _ = send.reset(STREAM_ERROR);
                    let _ = recv.stop(STREAM_ERROR);
                    bail!("no world was open to the local network in time for this connection");
                }
            };
            let tcp = match TcpStream::connect(address).await {
                Ok(tcp) => tcp,
                Err(error) => {
                    let _ = send.reset(STREAM_ERROR);
                    let _ = recv.stop(STREAM_ERROR);
                    return Err(error).with_context(|| format!("connect Minecraft at {address}. Check that the world is still open to LAN and that the port matches the one the game printed"));
                }
            };
            tracing::debug!(%address, "bridging a guest stream to Minecraft");
            bridge(tcp, send, recv).await
        }
        (STREAM_RELAY, _, Some(services)) => {
            relay::handle_control_stream(&services, send, recv).await
        }
        (tag, _, _) => {
            let _ = send.reset(STREAM_ERROR);
            let _ = recv.stop(STREAM_ERROR);
            bail!("a peer opened a stream tagged {tag}, which this node does not serve")
        }
    }
}

/// A single failed stream must not tear down the session, but silently
/// discarding its error leaves an unreachable Minecraft port looking exactly
/// like a healthy tunnel. Report it and keep serving.
fn handle_stream_completion(
    result: std::result::Result<Result<()>, tokio::task::JoinError>,
    role: &'static str,
) -> Result<()> {
    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => {
            tracing::warn!("{role} tunnel stream failed: {error:#}");
            Ok(())
        }
        Err(error) => Err(error).with_context(|| format!("{role} tunnel task panicked")),
    }
}

fn connection_close_result(error: quinn::ConnectionError) -> Result<()> {
    match error {
        // A peer that stopped on purpose ended this as cleanly as one that
        // never started: the player quit, which is not a failure to report.
        quinn::ConnectionError::ApplicationClosed(close)
            if close.error_code == VarInt::from_u32(0)
                || close.error_code == VarInt::from_u32(crate::session::STOPPED_CLOSE_CODE) =>
        {
            Ok(())
        }
        // Closed from this side, which this end already knows the reason for —
        // the variant carries no code to recover it from anyway. Whoever closed
        // it reports why; the tunnel only reports that it ended.
        quinn::ConnectionError::LocallyClosed => Ok(()),
        error => Err(error).context("QUIC tunnel connection closed"),
    }
}

async fn bridge(tcp: TcpStream, mut send: SendStream, mut recv: RecvStream) -> Result<()> {
    configure_tcp(&tcp)?;
    let (mut tcp_read, mut tcp_write) = tcp.into_split();
    let upload = async {
        copy(&mut tcp_read, &mut send)
            .await
            .context("copy TCP to QUIC")?;
        send.finish().context("finish QUIC upload")?;
        Result::<()>::Ok(())
    };
    let download = async {
        copy(&mut recv, &mut tcp_write)
            .await
            .context("copy QUIC to TCP")?;
        tcp_write.shutdown().await.context("finish TCP download")?;
        Result::<()>::Ok(())
    };
    tokio::try_join!(upload, download)?;
    Ok(())
}

fn configure_tcp(tcp: &TcpStream) -> Result<()> {
    tcp.set_nodelay(true)
        .context("enable low-latency TCP forwarding")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::{Duration, timeout};

    use crate::identity::Identity;
    use crate::magicsock::MagicSocket;
    use crate::network::SocketSet;
    use crate::transport::{accept_one, client_endpoint, connect_one, host_endpoint};

    async fn bound_socket() -> std::sync::Arc<MagicSocket> {
        MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap()
    }

    /// Endpoint handles are returned so callers keep them alive for the whole
    /// test; a `Connection` alone does not hold its endpoint open.
    struct Pair {
        _host_endpoint: quinn::Endpoint,
        _guest_endpoint: quinn::Endpoint,
        host: quinn::Connection,
        guest: quinn::Connection,
    }

    async fn connected_pair(host_identity: &Identity, guest_identity: &Identity) -> Pair {
        let host_endpoint = host_endpoint(bound_socket().await, host_identity).unwrap();
        let guest_endpoint = client_endpoint(bound_socket().await, guest_identity).unwrap();
        let host_addr = SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            host_endpoint.local_addr().unwrap().port(),
        ));
        let (accepted, connected) = tokio::join!(
            accept_one(&host_endpoint),
            connect_one(&guest_endpoint, host_addr)
        );
        Pair {
            _host_endpoint: host_endpoint,
            _guest_endpoint: guest_endpoint,
            host: accepted.unwrap(),
            guest: connected.unwrap(),
        }
    }

    #[test]
    fn accepts_clean_connection_shutdown() {
        let close = quinn::ApplicationClose {
            error_code: VarInt::from_u32(0),
            reason: Default::default(),
        };
        assert!(connection_close_result(quinn::ConnectionError::ApplicationClosed(close)).is_ok());
        assert!(connection_close_result(quinn::ConnectionError::LocallyClosed).is_ok());
    }

    #[tokio::test]
    async fn configures_tcp_for_low_latency() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap());
        let (accepted, connected) = tokio::join!(listener.accept(), client);
        let (accepted, _) = accepted.unwrap();
        connected.unwrap();

        configure_tcp(&accepted).unwrap();
        assert!(accepted.nodelay().unwrap());
    }

    #[tokio::test]
    async fn forwards_tcp_through_a_quic_stream() {
        let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let mut buffer = [0_u8; 1024];
            loop {
                let length = stream.read(&mut buffer).await.unwrap();
                if length == 0 {
                    break;
                }
                stream.write_all(&buffer[..length]).await.unwrap();
            }
        });

        let host_identity = Identity::generate().unwrap();
        let guest_identity = Identity::generate().unwrap();
        let pair = connected_pair(&host_identity, &guest_identity).await;
        let host_connection = pair.host.clone();
        let guest_connection = pair.guest.clone();

        let guest_listener = bind_guest_listener(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let guest_addr = guest_listener.local_addr().unwrap();
        let host_proxy = tokio::spawn(run_host_proxy(
            host_connection.clone(),
            MinecraftTarget::fixed(echo_addr),
            None,
        ));
        let guest_proxy = tokio::spawn(run_guest_proxy(
            guest_connection.clone(),
            guest_listener,
            None,
        ));

        timeout(Duration::from_secs(2), async {
            let mut client = TcpStream::connect(guest_addr).await.unwrap();
            client.write_all(b"pearl tunnel").await.unwrap();
            let mut response = [0_u8; 12];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"pearl tunnel");
        })
        .await
        .unwrap();

        guest_connection.close(VarInt::from_u32(0), b"test complete");
        let (host_result, guest_result) = tokio::join!(
            timeout(Duration::from_secs(2), host_proxy),
            timeout(Duration::from_secs(2), guest_proxy),
        );
        host_result.unwrap().unwrap().unwrap();
        guest_result.unwrap().unwrap().unwrap();
        echo_task.abort();
    }

    #[tokio::test]
    async fn keeps_proxies_running_until_minecraft_starts() {
        let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let minecraft_addr = reservation.local_addr().unwrap();
        drop(reservation);

        let host_identity = Identity::generate().unwrap();
        let guest_identity = Identity::generate().unwrap();
        let pair = connected_pair(&host_identity, &guest_identity).await;
        let host_connection = pair.host.clone();
        let guest_connection = pair.guest.clone();

        let guest_listener = bind_guest_listener(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let guest_addr = guest_listener.local_addr().unwrap();
        let host_proxy = tokio::spawn(run_host_proxy(
            host_connection.clone(),
            MinecraftTarget::fixed(minecraft_addr),
            None,
        ));
        let guest_proxy = tokio::spawn(run_guest_proxy(
            guest_connection.clone(),
            guest_listener,
            None,
        ));

        let mut early_client = TcpStream::connect(guest_addr).await.unwrap();
        early_client.write_all(b"early").await.unwrap();
        let mut early_response = [0_u8; 1];
        let _ = timeout(
            Duration::from_secs(1),
            early_client.read(&mut early_response),
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!host_proxy.is_finished());
        assert!(!guest_proxy.is_finished());

        let echo = TcpListener::bind(minecraft_addr).await.unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let mut buffer = [0_u8; 4];
            stream.read_exact(&mut buffer).await.unwrap();
            stream.write_all(&buffer).await.unwrap();
        });

        let mut client = TcpStream::connect(guest_addr).await.unwrap();
        client.write_all(b"late").await.unwrap();
        let mut response = [0_u8; 4];
        timeout(Duration::from_secs(2), client.read_exact(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&response, b"late");

        guest_connection.close(VarInt::from_u32(0), b"test complete");
        let (host_result, guest_result) = tokio::join!(
            timeout(Duration::from_secs(2), host_proxy),
            timeout(Duration::from_secs(2), guest_proxy),
        );
        host_result.unwrap().unwrap().unwrap();
        guest_result.unwrap().unwrap().unwrap();
        echo_task.await.unwrap();
    }
}
