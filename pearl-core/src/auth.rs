use std::collections::HashSet;
use std::fmt;

use anyhow::{Context, Result, bail};
use quinn::{Connection, RecvStream, SendStream};
use ring::hmac;

use crate::identity::{Identity, NodeId};
use crate::invite::RoomSecret;
use crate::transport;

const AUTH_VERSION: u8 = 1;
const MODE_SIGNAL_SERVER: u8 = 0;
const MODE_SECURE_INVITE: u8 = 1;
const STATUS_OK: u8 = 0;
const STATUS_CODE_MODE_DISABLED: u8 = 1;
const STATUS_PEER_MISMATCH: u8 = 2;
const STATUS_BAD_PROOF: u8 = 3;
const STATUS_PROTOCOL_ERROR: u8 = 4;
const INIT_MAGIC: [u8; 4] = *b"PRLA";
const CHALLENGE_MAGIC: [u8; 4] = *b"PRLC";
const PROOF_MAGIC: [u8; 4] = *b"PRLP";
const RESULT_MAGIC: [u8; 4] = *b"PRLO";
const NONCE_LEN: usize = 32;
const MAC_LEN: usize = 32;
const INIT_LEN: usize = 4 + 1 + 1 + NONCE_LEN;
const CHALLENGE_LEN: usize = 4 + NONCE_LEN;
const PROOF_LEN: usize = 4 + MAC_LEN;
const RESULT_LEN: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthenticationMode {
    SecureInvite,
    SignalServer,
}

impl fmt::Display for AuthenticationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SecureInvite => f.write_str("secure invite"),
            Self::SignalServer => f.write_str("six-digit code"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedPeer {
    pub node_id: NodeId,
    pub mode: AuthenticationMode,
}

#[derive(Debug, Clone, Copy)]
pub enum GuestAuthentication {
    SecureInvite(RoomSecret),
    SignalServer,
}

/// Authenticates one guest.
///
/// `signaled_peers` holds every node the signaling service has announced for
/// this room. It only matters in code-only mode, where the certificate is all
/// there is to check a guest against; a room can hold several guests, so this
/// is a set rather than the one peer a session used to expect.
pub async fn authenticate_host(
    connection: &Connection,
    identity: &Identity,
    room_secret: RoomSecret,
    signaled_peers: &HashSet<NodeId>,
    allow_code_only: bool,
) -> Result<AuthenticatedPeer> {
    let peer = transport::peer_node_id(connection).context("read guest certificate identity")?;
    let (mut send, mut recv) = connection
        .accept_bi()
        .await
        .context("accept authentication stream")?;
    let mut init = [0_u8; INIT_LEN];
    recv.read_exact(&mut init)
        .await
        .context("read authentication init")?;
    if init[..4] != INIT_MAGIC || init[4] != AUTH_VERSION {
        send_result(&mut send, STATUS_PROTOCOL_ERROR).await?;
        bail!("guest sent an unsupported authentication frame");
    }

    match init[5] {
        MODE_SECURE_INVITE => {
            let guest_nonce: [u8; NONCE_LEN] = init[6..]
                .try_into()
                .expect("authentication init contains a fixed nonce");
            let host_nonce = rand::random::<[u8; NONCE_LEN]>();
            let mut challenge = [0_u8; CHALLENGE_LEN];
            challenge[..4].copy_from_slice(&CHALLENGE_MAGIC);
            challenge[4..].copy_from_slice(&host_nonce);
            send.write_all(&challenge)
                .await
                .context("send authentication challenge")?;

            let mut proof = [0_u8; PROOF_LEN];
            recv.read_exact(&mut proof)
                .await
                .context("read guest authentication proof")?;
            if proof[..4] != PROOF_MAGIC {
                send_result(&mut send, STATUS_PROTOCOL_ERROR).await?;
                bail!("guest sent an invalid authentication proof frame");
            }
            let message = proof_message(identity.node_id(), peer, host_nonce, guest_nonce);
            let key = hmac::Key::new(hmac::HMAC_SHA256, room_secret.as_bytes());
            if hmac::verify(&key, &message, &proof[4..]).is_err() {
                send_result(&mut send, STATUS_BAD_PROOF).await?;
                bail!("guest room-secret proof failed");
            }
            send_result(&mut send, STATUS_OK).await?;
            Ok(AuthenticatedPeer {
                node_id: peer,
                mode: AuthenticationMode::SecureInvite,
            })
        }
        MODE_SIGNAL_SERVER => {
            if !allow_code_only {
                send_result(&mut send, STATUS_CODE_MODE_DISABLED).await?;
                bail!("host requires a secure invitation link");
            }
            if !signaled_peers.contains(&peer) {
                send_result(&mut send, STATUS_PEER_MISMATCH).await?;
                bail!("guest certificate differs from the signaling identity");
            }
            send_result(&mut send, STATUS_OK).await?;
            Ok(AuthenticatedPeer {
                node_id: peer,
                mode: AuthenticationMode::SignalServer,
            })
        }
        _ => {
            send_result(&mut send, STATUS_PROTOCOL_ERROR).await?;
            bail!("guest selected an unsupported authentication mode")
        }
    }
}

pub async fn authenticate_guest(
    connection: &Connection,
    identity: &Identity,
    authentication: GuestAuthentication,
) -> Result<AuthenticatedPeer> {
    let host = transport::peer_node_id(connection).context("read host certificate identity")?;
    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .context("open authentication stream")?;
    let guest_nonce = rand::random::<[u8; NONCE_LEN]>();
    let mut init = [0_u8; INIT_LEN];
    init[..4].copy_from_slice(&INIT_MAGIC);
    init[4] = AUTH_VERSION;
    init[5] = match authentication {
        GuestAuthentication::SecureInvite(_) => MODE_SECURE_INVITE,
        GuestAuthentication::SignalServer => MODE_SIGNAL_SERVER,
    };
    init[6..].copy_from_slice(&guest_nonce);
    send.write_all(&init)
        .await
        .context("send authentication init")?;

    let mode = match authentication {
        GuestAuthentication::SecureInvite(room_secret) => {
            let mut challenge = [0_u8; CHALLENGE_LEN];
            recv.read_exact(&mut challenge)
                .await
                .context("read host authentication challenge")?;
            if challenge[..4] != CHALLENGE_MAGIC {
                bail!("host sent an invalid authentication challenge");
            }
            let host_nonce: [u8; NONCE_LEN] = challenge[4..]
                .try_into()
                .expect("authentication challenge contains a fixed nonce");
            let message = proof_message(host, identity.node_id(), host_nonce, guest_nonce);
            let key = hmac::Key::new(hmac::HMAC_SHA256, room_secret.as_bytes());
            let tag = hmac::sign(&key, &message);
            let mut proof = [0_u8; PROOF_LEN];
            proof[..4].copy_from_slice(&PROOF_MAGIC);
            proof[4..].copy_from_slice(tag.as_ref());
            send.write_all(&proof)
                .await
                .context("send room-secret proof")?;
            send.finish().context("finish authentication request")?;
            AuthenticationMode::SecureInvite
        }
        GuestAuthentication::SignalServer => {
            send.finish().context("finish authentication request")?;
            AuthenticationMode::SignalServer
        }
    };

    read_result(&mut recv).await?;
    Ok(AuthenticatedPeer {
        node_id: host,
        mode,
    })
}

fn proof_message(
    host: NodeId,
    guest: NodeId,
    host_nonce: [u8; NONCE_LEN],
    guest_nonce: [u8; NONCE_LEN],
) -> [u8; 128] {
    let mut message = [0_u8; 128];
    message[..32].copy_from_slice(host.as_bytes());
    message[32..64].copy_from_slice(guest.as_bytes());
    message[64..96].copy_from_slice(&host_nonce);
    message[96..].copy_from_slice(&guest_nonce);
    message
}

async fn send_result(send: &mut SendStream, status: u8) -> Result<()> {
    let mut result = [0_u8; RESULT_LEN];
    result[..4].copy_from_slice(&RESULT_MAGIC);
    result[4] = status;
    send.write_all(&result)
        .await
        .context("send authentication result")?;
    send.finish().context("finish authentication response")
}

async fn read_result(recv: &mut RecvStream) -> Result<()> {
    let mut result = [0_u8; RESULT_LEN];
    recv.read_exact(&mut result)
        .await
        .context("read authentication result")?;
    if result[..4] != RESULT_MAGIC {
        bail!("host sent an invalid authentication result");
    }
    match result[4] {
        STATUS_OK => Ok(()),
        STATUS_CODE_MODE_DISABLED => bail!("host requires a secure invitation link"),
        STATUS_PEER_MISMATCH => bail!("certificate identity differs from signaling identity"),
        STATUS_BAD_PROOF => bail!("room-secret proof was rejected"),
        STATUS_PROTOCOL_ERROR => bail!("host rejected the authentication protocol"),
        _ => bail!("host returned an unknown authentication status"),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use super::*;
    use crate::invite::HostFingerprint;
    use crate::magicsock::MagicSocket;
    use crate::network::SocketSet;
    use crate::transport::{HostIdentity, accept_one, client_endpoint, connect_one, host_endpoint};

    async fn bound_socket() -> std::sync::Arc<MagicSocket> {
        MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap()
    }

    /// The endpoints are returned so the caller keeps them alive; a
    /// `Connection` alone does not hold its endpoint open.
    async fn connection_pair(
        host_identity: &Identity,
        guest_identity: &Identity,
        expected_host: HostIdentity,
    ) -> (Connection, Connection, quinn::Endpoint, quinn::Endpoint) {
        let host = host_endpoint(bound_socket().await, host_identity).unwrap();
        let guest = client_endpoint(bound_socket().await, guest_identity, expected_host).unwrap();
        let host_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, host.local_addr().unwrap().port()));
        let (accepted, connected) = tokio::join!(accept_one(&host), connect_one(&guest, host_addr));
        (accepted.unwrap(), connected.unwrap(), host, guest)
    }

    #[tokio::test]
    async fn authenticates_a_secure_invite() {
        let host_identity = Identity::generate().unwrap();
        let guest_identity = Identity::generate().unwrap();
        let secret = RoomSecret::from_bytes([7; 16]);
        let (host, guest, _host_endpoint, _guest_endpoint) = connection_pair(
            &host_identity,
            &guest_identity,
            HostIdentity::Fingerprint(HostFingerprint::from_node_id(host_identity.node_id())),
        )
        .await;

        let signaled = HashSet::from([guest_identity.node_id()]);
        let (host_result, guest_result) = tokio::join!(
            authenticate_host(&host, &host_identity, secret, &signaled, false,),
            authenticate_guest(
                &guest,
                &guest_identity,
                GuestAuthentication::SecureInvite(secret),
            ),
        );
        let host_peer = host_result.unwrap();
        let guest_peer = guest_result.unwrap();
        assert_eq!(host_peer.node_id, guest_identity.node_id());
        assert_eq!(guest_peer.node_id, host_identity.node_id());
        assert_eq!(host_peer.mode, AuthenticationMode::SecureInvite);
        assert_eq!(guest_peer.mode, AuthenticationMode::SecureInvite);
    }

    #[tokio::test]
    async fn rejects_an_incorrect_room_secret() {
        let host_identity = Identity::generate().unwrap();
        let guest_identity = Identity::generate().unwrap();
        let (host, guest, _host_endpoint, _guest_endpoint) = connection_pair(
            &host_identity,
            &guest_identity,
            HostIdentity::Fingerprint(HostFingerprint::from_node_id(host_identity.node_id())),
        )
        .await;

        let signaled = HashSet::from([guest_identity.node_id()]);
        let (host_result, guest_result) = tokio::join!(
            authenticate_host(
                &host,
                &host_identity,
                RoomSecret::from_bytes([1; 16]),
                &signaled,
                false,
            ),
            authenticate_guest(
                &guest,
                &guest_identity,
                GuestAuthentication::SecureInvite(RoomSecret::from_bytes([2; 16])),
            ),
        );
        assert!(host_result.is_err());
        assert!(guest_result.is_err());
    }

    #[tokio::test]
    async fn code_only_mode_uses_signaling_identities() {
        let host_identity = Identity::generate().unwrap();
        let guest_identity = Identity::generate().unwrap();
        let (host, guest, _host_endpoint, _guest_endpoint) = connection_pair(
            &host_identity,
            &guest_identity,
            HostIdentity::SignalServer(host_identity.node_id()),
        )
        .await;

        let signaled = HashSet::from([guest_identity.node_id()]);
        let (host_result, guest_result) = tokio::join!(
            authenticate_host(
                &host,
                &host_identity,
                RoomSecret::from_bytes([0; 16]),
                &signaled,
                true,
            ),
            authenticate_guest(&guest, &guest_identity, GuestAuthentication::SignalServer,),
        );
        assert_eq!(host_result.unwrap().mode, AuthenticationMode::SignalServer);
        assert_eq!(guest_result.unwrap().mode, AuthenticationMode::SignalServer);
    }

    #[tokio::test]
    async fn secure_host_rejects_code_only_authentication() {
        let host_identity = Identity::generate().unwrap();
        let guest_identity = Identity::generate().unwrap();
        let (host, guest, _host_endpoint, _guest_endpoint) = connection_pair(
            &host_identity,
            &guest_identity,
            HostIdentity::SignalServer(host_identity.node_id()),
        )
        .await;

        let signaled = HashSet::from([guest_identity.node_id()]);
        let (host_result, guest_result) = tokio::join!(
            authenticate_host(
                &host,
                &host_identity,
                RoomSecret::from_bytes([0; 16]),
                &signaled,
                false,
            ),
            authenticate_guest(&guest, &guest_identity, GuestAuthentication::SignalServer,),
        );
        assert!(host_result.is_err());
        assert!(guest_result.is_err());
    }
}
