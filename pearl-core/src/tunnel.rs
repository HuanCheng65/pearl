use std::net::SocketAddr;

use anyhow::{Context, Result};
use quinn::{Connection, RecvStream, SendStream, VarInt};

use crate::gamelog::MinecraftTarget;
use tokio::io::{AsyncWriteExt, copy};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

const STREAM_ERROR: VarInt = VarInt::from_u32(1);

pub async fn bind_guest_listener(address: SocketAddr) -> Result<TcpListener> {
    TcpListener::bind(address)
        .await
        .with_context(|| format!("bind local TCP proxy at {address}"))
}

pub async fn run_host_proxy(connection: Connection, minecraft: MinecraftTarget) -> Result<()> {
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            biased;

            stream = connection.accept_bi() => {
                let (send, recv) = match stream {
                    Ok(stream) => stream,
                    Err(error) => return connection_close_result(error),
                };
                let mut minecraft = minecraft.clone();
                streams.spawn(async move {
                    // A guest can be in the room before the world is opened, so
                    // the stream waits for a port rather than failing on one
                    // that is not known yet.
                    let address = minecraft.resolve().await?;
                    let tcp = match TcpStream::connect(address).await {
                        Ok(tcp) => tcp,
                        Err(error) => {
                            let mut send = send;
                            let mut recv = recv;
                            let _ = send.reset(STREAM_ERROR);
                            let _ = recv.stop(STREAM_ERROR);
                            return Err(error).with_context(|| format!("connect Minecraft at {address}. Check that the world is still open to LAN and that the port matches the one the game printed"));
                        }
                    };
                    tracing::debug!(%address, "bridging a guest stream to Minecraft");
                    bridge(tcp, send, recv).await
                });
            }
            completed = streams.join_next(), if !streams.is_empty() => {
                if let Some(result) = completed {
                    handle_stream_completion(result, "host")?;
                }
            }
        }
    }
}

pub async fn run_guest_proxy(connection: Connection, listener: TcpListener) -> Result<()> {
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
                    let (send, recv) = connection.open_bi().await.context("open QUIC tunnel stream")?;
                    tracing::debug!("bridging a local Minecraft connection to the host");
                    bridge(tcp, send, recv).await
                });
            }
            completed = streams.join_next(), if !streams.is_empty() => {
                if let Some(result) = completed {
                    handle_stream_completion(result, "guest")?;
                }
            }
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
        quinn::ConnectionError::ApplicationClosed(close)
            if close.error_code == VarInt::from_u32(0) =>
        {
            Ok(())
        }
        quinn::ConnectionError::LocallyClosed => Ok(()),
        error => Err(error).context("QUIC tunnel connection closed"),
    }
}

async fn bridge(tcp: TcpStream, mut send: SendStream, mut recv: RecvStream) -> Result<()> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::{Duration, timeout};

    use crate::identity::Identity;
    use crate::invite::HostFingerprint;
    use crate::magicsock::MagicSocket;
    use crate::network::SocketSet;
    use crate::transport::{HostIdentity, accept_one, client_endpoint, connect_one, host_endpoint};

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
        let guest_endpoint = client_endpoint(
            bound_socket().await,
            guest_identity,
            HostIdentity::Fingerprint(HostFingerprint::from_node_id(host_identity.node_id())),
        )
        .unwrap();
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
        ));
        let guest_proxy = tokio::spawn(run_guest_proxy(guest_connection.clone(), guest_listener));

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
        ));
        let guest_proxy = tokio::spawn(run_guest_proxy(guest_connection.clone(), guest_listener));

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
