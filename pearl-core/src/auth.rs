//! Mutual authentication from a six-digit password (DESIGN §3.2).
//!
//! Both sides run SPAKE2 over the six digits and get a shared key that is high
//! entropy even though the password is not. The protocol leaks nothing that
//! can be attacked offline: an attacker who does not know the password learns
//! only whether one guess was right, and has to open a new connection for the
//! next one. That is what makes six digits enough — the host counts failures
//! and stops.
//!
//! TLS deliberately verifies nothing beyond "this is a well-formed Ed25519
//! self-signed certificate". Identity comes entirely from the password
//! exchange, which is why the channel binding below is not optional.
//!
//! ## Channel binding
//!
//! The key confirmation mixes in the QUIC connection's exported keying
//! material (RFC 5705) along with both certificates' node IDs. Without it, a
//! signaling service that opened one connection to each side and copied the
//! key-exchange messages between them would end up sharing a key with both and
//! sitting in the middle of the conversation. With it, the two connections
//! export different material, the confirmations cannot match, and the relay
//! fails.
//!
//! This is the part of the scheme that is easy to get wrong and produces no
//! symptom when it is wrong: a build with the binding removed still lets the
//! right password connect. `a_relayed_connection_cannot_authenticate` is the
//! test that would notice.

use std::fmt;

use anyhow::{Context, Result, bail};
use quinn::{Connection, RecvStream, SendStream, ZeroRttAccepted};
use ring::hkdf;
use spake2::{Ed25519Group, Identity as PakeIdentity, Password, Spake2};
use subtle::ConstantTimeEq;

use crate::identity::{Identity, NodeId};
use crate::invite::RoomPassword;
use crate::transport;

const AUTH_VERSION: u8 = 2;
const INIT_MAGIC: [u8; 4] = *b"PRLA";
const CHALLENGE_MAGIC: [u8; 4] = *b"PRLC";
const CONFIRM_MAGIC: [u8; 4] = *b"PRLP";
const RESULT_MAGIC: [u8; 4] = *b"PRLO";

const STATUS_OK: u8 = 0;
const STATUS_BAD_PASSWORD: u8 = 1;
const STATUS_PROTOCOL_ERROR: u8 = 2;
const STATUS_ROOM_LOCKED: u8 = 3;

const CONFIRM_LEN: usize = 32;
const EXPORTER_LEN: usize = 32;
/// A SPAKE2 message over Ed25519 is 33 bytes; the bound leaves room for a
/// future group without letting a peer ask for an unbounded allocation.
const MAX_PAKE_MESSAGE: usize = 256;

/// Label for the QUIC key export. Distinct from anything else the connection
/// exports, so the value cannot be reused for another purpose.
const EXPORTER_LABEL: &[u8] = b"EXPORTER-pearl-pake-v1";
const GUEST_CONFIRM_LABEL: &[u8] = b"pearl-confirm-guest-v1";
const HOST_CONFIRM_LABEL: &[u8] = b"pearl-confirm-host-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedPeer {
    pub node_id: NodeId,
}

/// Why a guest was turned away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectionReason {
    /// The password did not match. This is the one that counts towards the
    /// host's failure limit.
    BadPassword,
    Protocol,
    RoomLocked,
}

#[derive(Debug)]
pub struct AuthenticationError {
    pub reason: RejectionReason,
    pub detail: anyhow::Error,
}

impl fmt::Display for AuthenticationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#}", self.detail)
    }
}

impl std::error::Error for AuthenticationError {}

/// Runs the host half of the exchange.
///
/// `locked` refuses the guest before any password work happens, which is how
/// the failure limit is enforced without giving an attacker a faster oracle.
pub async fn authenticate_host(
    connection: &Connection,
    identity: &Identity,
    password: RoomPassword,
    locked: bool,
) -> Result<AuthenticatedPeer, AuthenticationError> {
    let guest = transport::peer_node_id(connection)
        .map_err(|error| protocol_error(error.context("read the guest certificate identity")))?;
    let host = identity.node_id();

    let (mut send, mut recv) = connection.accept_bi().await.map_err(|error| {
        protocol_error(anyhow::Error::new(error).context("accept the authentication stream"))
    })?;

    if locked {
        let _ = send_result(&mut send, STATUS_ROOM_LOCKED, &[0_u8; CONFIRM_LEN]).await;
        return Err(AuthenticationError {
            reason: RejectionReason::RoomLocked,
            detail: anyhow::anyhow!(
                "the room stopped accepting guests after repeated wrong passwords"
            ),
        });
    }

    let guest_message = match read_pake(&mut recv, INIT_MAGIC, true).await {
        Ok(message) => message,
        Err(error) => {
            let _ = send_result(&mut send, STATUS_PROTOCOL_ERROR, &[0_u8; CONFIRM_LEN]).await;
            return Err(protocol_error(error));
        }
    };

    let (state, host_message) = Spake2::<Ed25519Group>::start_a(
        &Password::new(password.as_bytes()),
        &PakeIdentity::new(host.as_bytes()),
        &PakeIdentity::new(guest.as_bytes()),
    );
    if let Err(error) = write_pake(&mut send, CHALLENGE_MAGIC, &host_message, false).await {
        return Err(protocol_error(error));
    }

    // A wrong password produces a different key rather than an error here, so
    // failing at this point means the peer sent something malformed.
    let key = state
        .finish(&guest_message)
        .map_err(|error| protocol_error(anyhow::anyhow!("key exchange failed: {error}")))?;
    let binding = channel_binding(connection, host, guest).map_err(protocol_error)?;

    let mut offered = [0_u8; CONFIRM_LEN];
    if let Err(error) = read_exact_frame(&mut recv, CONFIRM_MAGIC, &mut offered).await {
        let _ = send_result(&mut send, STATUS_PROTOCOL_ERROR, &[0_u8; CONFIRM_LEN]).await;
        return Err(protocol_error(error));
    }

    let expected = confirmation(&key, &binding, GUEST_CONFIRM_LABEL);
    if !bool::from(expected[..].ct_eq(&offered[..])) {
        // Nothing derived from the real password goes back: a guess must cost
        // a whole connection and teach the caller only yes or no.
        let _ = send_result(&mut send, STATUS_BAD_PASSWORD, &[0_u8; CONFIRM_LEN]).await;
        return Err(AuthenticationError {
            reason: RejectionReason::BadPassword,
            detail: anyhow::anyhow!("the guest used a different room password"),
        });
    }

    let ours = confirmation(&key, &binding, HOST_CONFIRM_LABEL);
    send_result(&mut send, STATUS_OK, &ours)
        .await
        .map_err(protocol_error)?;
    Ok(AuthenticatedPeer { node_id: guest })
}

/// Runs the guest half of the exchange.
pub async fn authenticate_guest(
    connection: &Connection,
    identity: &Identity,
    password: RoomPassword,
) -> Result<AuthenticatedPeer> {
    let host = transport::peer_node_id(connection).context("read the host certificate identity")?;
    let guest = identity.node_id();
    let (mut send, recv) = connection
        .open_bi()
        .await
        .context("open the authentication stream")?;
    let (state, guest_message) = Spake2::<Ed25519Group>::start_b(
        &Password::new(password.as_bytes()),
        &PakeIdentity::new(host.as_bytes()),
        &PakeIdentity::new(guest.as_bytes()),
    );
    write_pake(&mut send, INIT_MAGIC, &guest_message, true).await?;

    finish_guest_auth(connection, state, send, recv, host, guest).await
}

/// Starts the replay-safe half of authentication in TLS early data.
///
/// The invitation's room membership still comes from SPAKE2, and its final
/// confirmation still waits for the completed connection's exporter. A server
/// that rejects early data gets a fresh ordinary authentication stream on the
/// same connection.
pub async fn authenticate_guest_0rtt(
    connection: &Connection,
    identity: &Identity,
    password: RoomPassword,
    expected_host: NodeId,
    accepted: ZeroRttAccepted,
) -> Result<AuthenticatedPeer> {
    let guest = identity.node_id();
    let early: Result<_> = async {
        let (mut send, recv) = connection
            .open_bi()
            .await
            .context("open the early authentication stream")?;
        let (state, guest_message) = Spake2::<Ed25519Group>::start_b(
            &Password::new(password.as_bytes()),
            &PakeIdentity::new(expected_host.as_bytes()),
            &PakeIdentity::new(guest.as_bytes()),
        );
        write_pake(&mut send, INIT_MAGIC, &guest_message, true).await?;
        Ok((state, send, recv))
    }
    .await;

    if !accepted.await {
        tracing::debug!(host = %expected_host, "TLS early data was declined; retrying authentication");
        return authenticate_guest(connection, identity, password).await;
    }

    let host = transport::peer_node_id(connection).context("read the host certificate identity")?;
    if host != expected_host {
        bail!("the connected host identity differs from the room member that was selected");
    }
    let (state, send, recv) = early?;
    finish_guest_auth(connection, state, send, recv, host, guest).await
}

async fn finish_guest_auth(
    connection: &Connection,
    state: Spake2<Ed25519Group>,
    mut send: SendStream,
    mut recv: RecvStream,
    host: NodeId,
    guest: NodeId,
) -> Result<AuthenticatedPeer> {
    // A host that has stopped admitting guests answers with a result instead
    // of a challenge, so both shapes have to be expected here.
    let host_message = match read_host_reply(&mut recv).await? {
        HostReply::Challenge(message) => message,
        HostReply::Result(status, _) => return Err(status_error(status)),
    };
    let key = state
        .finish(&host_message)
        .map_err(|error| anyhow::anyhow!("key exchange failed: {error}"))?;
    let binding = channel_binding(connection, host, guest)?;

    let ours = confirmation(&key, &binding, GUEST_CONFIRM_LABEL);
    write_frame(&mut send, CONFIRM_MAGIC, &ours).await?;
    send.finish().context("finish the authentication request")?;

    let (status, offered) = match read_host_reply(&mut recv).await? {
        HostReply::Result(status, confirm) => (status, confirm),
        HostReply::Challenge(_) => bail!("the host repeated its key exchange message"),
    };
    if status != STATUS_OK {
        return Err(status_error(status));
    }

    // The host proves it knew the password too. Skipping this would let anyone
    // who can answer on the address impersonate the room.
    let expected = confirmation(&key, &binding, HOST_CONFIRM_LABEL);
    if !bool::from(expected[..].ct_eq(&offered[..])) {
        bail!("the host could not prove it knows the room password");
    }
    Ok(AuthenticatedPeer { node_id: host })
}

/// Ties the exchange to this exact QUIC connection and this exact pair of
/// certificates.
fn channel_binding(connection: &Connection, host: NodeId, guest: NodeId) -> Result<Vec<u8>> {
    let mut exporter = [0_u8; EXPORTER_LEN];
    connection
        .export_keying_material(&mut exporter, EXPORTER_LABEL, b"")
        .map_err(|_| anyhow::anyhow!("the QUIC connection cannot export keying material"))?;
    let mut binding = Vec::with_capacity(EXPORTER_LEN + 64);
    binding.extend_from_slice(&exporter);
    binding.extend_from_slice(host.as_bytes());
    binding.extend_from_slice(guest.as_bytes());
    Ok(binding)
}

fn confirmation(key: &[u8], binding: &[u8], label: &[u8]) -> [u8; CONFIRM_LEN] {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]);
    let prk = salt.extract(key);
    let info: [&[u8]; 2] = [label, binding];
    let mut output = [0_u8; CONFIRM_LEN];
    prk.expand(&info, hkdf::HKDF_SHA256)
        .expect("HKDF-SHA256 produces 32 bytes")
        .fill(&mut output)
        .expect("HKDF-SHA256 fills a 32-byte buffer");
    output
}

fn protocol_error(detail: anyhow::Error) -> AuthenticationError {
    AuthenticationError {
        reason: RejectionReason::Protocol,
        detail,
    }
}

async fn write_pake(
    send: &mut SendStream,
    magic: [u8; 4],
    message: &[u8],
    versioned: bool,
) -> Result<()> {
    let mut frame = Vec::with_capacity(message.len() + 7);
    frame.extend_from_slice(&magic);
    if versioned {
        frame.push(AUTH_VERSION);
    }
    frame.extend_from_slice(&(message.len() as u16).to_be_bytes());
    frame.extend_from_slice(message);
    send.write_all(&frame)
        .await
        .context("send a key-exchange frame")
}

async fn read_pake(recv: &mut RecvStream, magic: [u8; 4], versioned: bool) -> Result<Vec<u8>> {
    let mut header = [0_u8; 4];
    recv.read_exact(&mut header)
        .await
        .context("read a key-exchange frame")?;
    if header != magic {
        bail!("the peer sent an unexpected authentication frame");
    }
    if versioned {
        let mut version = [0_u8; 1];
        recv.read_exact(&mut version)
            .await
            .context("read the authentication version")?;
        validate_auth_version(version[0])?;
    }
    read_pake_body(recv).await
}

fn validate_auth_version(version: u8) -> Result<()> {
    if version != AUTH_VERSION {
        bail!(
            "the peer speaks authentication version {version} and this build speaks {AUTH_VERSION}"
        );
    }
    Ok(())
}

async fn read_pake_body(recv: &mut RecvStream) -> Result<Vec<u8>> {
    let mut length = [0_u8; 2];
    recv.read_exact(&mut length)
        .await
        .context("read the key-exchange message length")?;
    let length = usize::from(u16::from_be_bytes(length));
    if length == 0 || length > MAX_PAKE_MESSAGE {
        bail!("the peer announced a {length}-byte key-exchange message");
    }
    let mut message = vec![0_u8; length];
    recv.read_exact(&mut message)
        .await
        .context("read the key-exchange message")?;
    Ok(message)
}

async fn write_frame(send: &mut SendStream, magic: [u8; 4], body: &[u8]) -> Result<()> {
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&magic);
    frame.extend_from_slice(body);
    send.write_all(&frame)
        .await
        .context("send an authentication frame")
}

async fn read_exact_frame(recv: &mut RecvStream, magic: [u8; 4], body: &mut [u8]) -> Result<()> {
    let mut header = [0_u8; 4];
    recv.read_exact(&mut header)
        .await
        .context("read an authentication frame")?;
    if header != magic {
        bail!("the peer sent an unexpected authentication frame");
    }
    recv.read_exact(body)
        .await
        .context("read an authentication frame body")
}

async fn send_result(send: &mut SendStream, status: u8, confirm: &[u8]) -> Result<()> {
    let mut frame = Vec::with_capacity(5 + confirm.len());
    frame.extend_from_slice(&RESULT_MAGIC);
    frame.push(status);
    frame.extend_from_slice(confirm);
    send.write_all(&frame)
        .await
        .context("send the authentication result")?;
    send.finish().context("finish the authentication response")
}

/// What the host can legitimately send next.
enum HostReply {
    Challenge(Vec<u8>),
    Result(u8, [u8; CONFIRM_LEN]),
}

async fn read_host_reply(recv: &mut RecvStream) -> Result<HostReply> {
    let mut magic = [0_u8; 4];
    recv.read_exact(&mut magic)
        .await
        .context("read the host reply")?;
    match magic {
        CHALLENGE_MAGIC => Ok(HostReply::Challenge(read_pake_body(recv).await?)),
        RESULT_MAGIC => {
            let mut status = [0_u8; 1];
            recv.read_exact(&mut status)
                .await
                .context("read the authentication status")?;
            let mut confirm = [0_u8; CONFIRM_LEN];
            recv.read_exact(&mut confirm)
                .await
                .context("read the host confirmation")?;
            Ok(HostReply::Result(status[0], confirm))
        }
        _ => bail!("the host sent an unexpected authentication frame"),
    }
}

fn status_error(status: u8) -> anyhow::Error {
    match status {
        STATUS_BAD_PASSWORD => anyhow::anyhow!("the room password did not match"),
        STATUS_ROOM_LOCKED => anyhow::anyhow!(
            "the room stopped accepting guests after repeated wrong passwords; ask the host to reopen it"
        ),
        _ => anyhow::anyhow!("the host rejected the authentication protocol"),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use super::*;
    use crate::magicsock::MagicSocket;
    use crate::network::SocketSet;
    use crate::transport::{
        ClientConnection, accept_one, client_endpoint, connect_one, connect_one_0rtt,
        host_endpoint, server_config,
    };

    async fn bound_socket() -> Arc<MagicSocket> {
        MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap()
    }

    /// The endpoints are returned so the caller keeps them alive; a
    /// `Connection` alone does not hold its endpoint open.
    struct Pair {
        host: Connection,
        guest: Connection,
        _host_endpoint: quinn::Endpoint,
        _guest_endpoint: quinn::Endpoint,
    }

    async fn connect(host_identity: &Identity, guest_identity: &Identity) -> Pair {
        let host = host_endpoint(bound_socket().await, host_identity).unwrap();
        let guest = client_endpoint(bound_socket().await, guest_identity).unwrap();
        let host_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, host.local_addr().unwrap().port()));
        let (accepted, connected) = tokio::join!(accept_one(&host), connect_one(&guest, host_addr));
        Pair {
            host: accepted.unwrap(),
            guest: connected.unwrap(),
            _host_endpoint: host,
            _guest_endpoint: guest,
        }
    }

    fn password(value: u32) -> RoomPassword {
        RoomPassword::from_u32(value).unwrap()
    }

    async fn accept_and_authenticate(
        endpoint: quinn::Endpoint,
        identity: Identity,
        password: RoomPassword,
    ) -> (Connection, AuthenticatedPeer) {
        let incoming = endpoint.accept().await.unwrap();
        let connecting = incoming.accept().unwrap();
        let (connection, established) = connecting.into_0rtt().unwrap();
        let _early_data_accepted = established.await;
        let authenticated = authenticate_host(&connection, &identity, password, false)
            .await
            .unwrap();
        (connection, authenticated)
    }

    async fn seed_resumption(
        host: &quinn::Endpoint,
        guest: &quinn::Endpoint,
        host_addr: SocketAddr,
        host_identity: &Identity,
        guest_identity: &Identity,
        password: RoomPassword,
    ) {
        let accepting = tokio::spawn(accept_and_authenticate(
            host.clone(),
            host_identity.clone(),
            password,
        ));
        let ClientConnection::Established(connection) =
            connect_one_0rtt(guest, host_addr, host_identity.node_id())
                .await
                .unwrap()
        else {
            panic!("the first connection cannot have resumption state");
        };
        authenticate_guest(&connection, guest_identity, password)
            .await
            .unwrap();
        let (accepted, _) = accepting.await.unwrap();
        connection.close(quinn::VarInt::from_u32(0), b"resumption seeded");
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), accepted.closed()).await;
    }

    #[tokio::test]
    async fn the_same_password_authenticates_both_directions() {
        let host_identity = Identity::generate().unwrap();
        let guest_identity = Identity::generate().unwrap();
        let pair = connect(&host_identity, &guest_identity).await;
        let shared = password(517_304);

        let (host_result, guest_result) = tokio::join!(
            authenticate_host(&pair.host, &host_identity, shared, false),
            authenticate_guest(&pair.guest, &guest_identity, shared),
        );
        assert_eq!(
            host_result.unwrap().node_id,
            guest_identity.node_id(),
            "the host learns which node it let in",
        );
        assert_eq!(
            guest_result.unwrap().node_id,
            host_identity.node_id(),
            "the guest learns it reached the real host",
        );
    }

    #[tokio::test]
    async fn a_resumed_connection_authenticates_with_zero_rtt() {
        let host_identity = Identity::generate().unwrap();
        let guest_identity = Identity::generate().unwrap();
        let shared = password(517_304);
        let host = host_endpoint(bound_socket().await, &host_identity).unwrap();
        let guest = client_endpoint(bound_socket().await, &guest_identity).unwrap();
        let host_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, host.local_addr().unwrap().port()));
        seed_resumption(
            &host,
            &guest,
            host_addr,
            &host_identity,
            &guest_identity,
            shared,
        )
        .await;
        guest.close(quinn::VarInt::from_u32(0), b"replace client endpoint");
        drop(guest);
        let guest = client_endpoint(bound_socket().await, &guest_identity).unwrap();

        let accepting = tokio::spawn(accept_and_authenticate(
            host.clone(),
            host_identity.clone(),
            shared,
        ));
        let ClientConnection::ZeroRtt {
            connection,
            accepted,
        } = connect_one_0rtt(&guest, host_addr, host_identity.node_id())
            .await
            .unwrap()
        else {
            panic!("the first connection should have supplied resumption state");
        };
        let authenticated = authenticate_guest_0rtt(
            &connection,
            &guest_identity,
            shared,
            host_identity.node_id(),
            accepted,
        )
        .await
        .unwrap();
        assert_eq!(authenticated.node_id, host_identity.node_id());
        let (_, host_authenticated) = accepting.await.unwrap();
        assert_eq!(host_authenticated.node_id, guest_identity.node_id());
    }

    #[tokio::test]
    async fn rejected_zero_rtt_falls_back_to_fresh_authentication() {
        let host_identity = Identity::generate().unwrap();
        let guest_identity = Identity::generate().unwrap();
        let shared = password(517_304);
        let host = host_endpoint(bound_socket().await, &host_identity).unwrap();
        let guest = client_endpoint(bound_socket().await, &guest_identity).unwrap();
        let host_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, host.local_addr().unwrap().port()));
        seed_resumption(
            &host,
            &guest,
            host_addr,
            &host_identity,
            &guest_identity,
            shared,
        )
        .await;

        // A fresh server config has the same identity and an empty resumption
        // store, which makes it complete TLS while declining the early stream.
        host.set_server_config(Some(server_config(&host_identity).unwrap()));
        let accepting = tokio::spawn(accept_and_authenticate(
            host.clone(),
            host_identity.clone(),
            shared,
        ));
        let ClientConnection::ZeroRtt {
            connection,
            accepted,
        } = connect_one_0rtt(&guest, host_addr, host_identity.node_id())
            .await
            .unwrap()
        else {
            panic!("the client should still have its cached resumption state");
        };
        let authenticated = authenticate_guest_0rtt(
            &connection,
            &guest_identity,
            shared,
            host_identity.node_id(),
            accepted,
        )
        .await
        .unwrap();
        assert_eq!(authenticated.node_id, host_identity.node_id());
        let (_, host_authenticated) = accepting.await.unwrap();
        assert_eq!(host_authenticated.node_id, guest_identity.node_id());
    }

    #[test]
    fn authentication_versions_are_checked_explicitly() {
        assert!(validate_auth_version(AUTH_VERSION).is_ok());
        let future = AUTH_VERSION.wrapping_add(1);
        let error = validate_auth_version(future).unwrap_err();
        assert!(error.to_string().contains(&future.to_string()));
        assert!(error.to_string().contains(&AUTH_VERSION.to_string()));
    }

    #[tokio::test]
    async fn a_wrong_password_is_rejected_as_a_wrong_password() {
        let host_identity = Identity::generate().unwrap();
        let guest_identity = Identity::generate().unwrap();
        let pair = connect(&host_identity, &guest_identity).await;

        let (host_result, guest_result) = tokio::join!(
            authenticate_host(&pair.host, &host_identity, password(517_304), false),
            authenticate_guest(&pair.guest, &guest_identity, password(517_305)),
        );
        let error = host_result.expect_err("one digit out is still wrong");
        assert_eq!(
            error.reason,
            RejectionReason::BadPassword,
            "only a wrong password counts towards the failure limit",
        );
        assert!(
            guest_result
                .unwrap_err()
                .to_string()
                .contains("password did not match"),
            "the guest is told what was wrong",
        );
    }

    /// The limit has to bite before any password work, so an attacker cannot
    /// use a locked room as a faster oracle.
    #[tokio::test]
    async fn a_locked_room_turns_guests_away_without_checking() {
        let host_identity = Identity::generate().unwrap();
        let guest_identity = Identity::generate().unwrap();
        let pair = connect(&host_identity, &guest_identity).await;
        let shared = password(517_304);

        let (host_result, guest_result) = tokio::join!(
            authenticate_host(&pair.host, &host_identity, shared, true),
            authenticate_guest(&pair.guest, &guest_identity, shared),
        );
        assert_eq!(
            host_result.expect_err("a locked room admits nobody").reason,
            RejectionReason::RoomLocked,
        );
        assert!(
            guest_result
                .unwrap_err()
                .to_string()
                .contains("stopped accepting guests"),
        );
    }

    /// The test the whole scheme rests on.
    ///
    /// A compromised signaling service can open one connection to each side
    /// and copy the key-exchange messages across, which defeats a password
    /// exchange that is not bound to its channel. Here the two connections
    /// export different keying material, so the confirmations cannot line up
    /// and both halves of the relay fail — even though the attacker relayed
    /// every byte faithfully and both victims used the correct password.
    #[tokio::test]
    async fn a_relayed_connection_cannot_authenticate() {
        let host_identity = Identity::generate().unwrap();
        let guest_identity = Identity::generate().unwrap();
        let attacker = Identity::generate().unwrap();
        let shared = password(517_304);

        let to_host = connect(&host_identity, &attacker).await;
        let from_guest = connect(&attacker, &guest_identity).await;

        let relay = tokio::spawn({
            let host_side = to_host.guest.clone();
            let guest_side = from_guest.host.clone();
            async move {
                let (mut to_host_send, mut to_host_recv) = host_side.open_bi().await.unwrap();
                let (mut to_guest_send, mut to_guest_recv) = guest_side.accept_bi().await.unwrap();
                let mut from_guest = [0_u8; 512];
                let mut from_host = [0_u8; 512];
                loop {
                    tokio::select! {
                        read = to_guest_recv.read(&mut from_guest) => match read {
                            Ok(Some(len)) => {
                                if to_host_send.write_all(&from_guest[..len]).await.is_err() {
                                    return;
                                }
                            }
                            _ => return,
                        },
                        read = to_host_recv.read(&mut from_host) => match read {
                            Ok(Some(len)) => {
                                if to_guest_send.write_all(&from_host[..len]).await.is_err() {
                                    return;
                                }
                            }
                            _ => return,
                        },
                    }
                }
            }
        });

        let (host_result, guest_result) = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            futures_util::future::join(
                authenticate_host(&to_host.host, &host_identity, shared, false),
                authenticate_guest(&from_guest.guest, &guest_identity, shared),
            ),
        )
        .await
        .expect("neither side hangs waiting for the relay");
        relay.abort();

        assert!(
            host_result.is_err(),
            "the host must not accept a relayed guest",
        );
        assert!(
            guest_result.is_err(),
            "the guest must not accept a relayed host",
        );
    }

    /// Two connections between the same pair, with the same password, must
    /// still derive different bindings — that difference is what defeats a
    /// relay.
    #[tokio::test]
    async fn the_binding_is_specific_to_one_connection() {
        let host_identity = Identity::generate().unwrap();
        let guest_identity = Identity::generate().unwrap();
        let first = connect(&host_identity, &guest_identity).await;
        let second = connect(&host_identity, &guest_identity).await;

        let one = channel_binding(
            &first.host,
            host_identity.node_id(),
            guest_identity.node_id(),
        )
        .unwrap();
        let two = channel_binding(
            &second.host,
            host_identity.node_id(),
            guest_identity.node_id(),
        )
        .unwrap();
        assert_ne!(one, two, "each connection binds to its own exporter");
        assert_eq!(
            one.len(),
            EXPORTER_LEN + 64,
            "the binding covers both certificates as well as the exporter",
        );
    }

    #[test]
    fn confirmations_for_the_two_roles_never_collide() {
        let key = [7_u8; 32];
        let binding = [9_u8; 96];
        let guest = confirmation(&key, &binding, GUEST_CONFIRM_LABEL);
        let host = confirmation(&key, &binding, HOST_CONFIRM_LABEL);
        assert_ne!(
            guest, host,
            "a guest must not be able to replay the host's proof back at it",
        );
    }
}
