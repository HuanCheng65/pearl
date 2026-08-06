use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    AckFrequencyConfig, ClientConfig, Endpoint, EndpointConfig, ServerConfig, TransportConfig,
    VarInt, ZeroRttAccepted,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};

use crate::frame::ProbeKey;
use crate::identity::{Identity, NodeId, node_id_from_certificate};
use crate::magicsock::MagicSocket;

const ALPN: &[u8] = b"pearl/1";
const MAX_UDP_PAYLOAD_SIZE: u16 = 1_200;
const STREAM_WINDOW: u32 = 4 * 1024 * 1024;
const CONNECTION_WINDOW: u32 = 8 * 1024 * 1024;
const MAX_ACK_DELAY: Duration = Duration::from_millis(5);

/// Rustls permits resumption across configs only when their certificate
/// verifier and client credential resolver are the same Arc instances. Keep
/// the full client config per process identity so recreated endpoints retain
/// that security policy together with rustls's bounded session cache.
static CLIENT_CONFIGS: LazyLock<Mutex<HashMap<NodeId, ClientConfig>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Accepts any well-formed Ed25519 self-signed certificate.
///
/// TLS is deliberately not where peers are authenticated. A certificate here
/// only establishes that the connection has a stable, self-consistent identity
/// to bind to; who that identity belongs to is settled afterwards by the
/// password exchange in [`crate::auth`], whose confirmation covers both
/// certificates and this connection's exported keying material. Checking a
/// fingerprint here as well would only re-introduce the long invitation string
/// that the password replaced.
#[derive(Debug)]
struct PeerVerifier {
    provider: Arc<CryptoProvider>,
}

impl PeerVerifier {
    fn new(provider: Arc<CryptoProvider>) -> Arc<Self> {
        Arc::new(Self { provider })
    }

    fn verify_identity(&self, certificate: &CertificateDer<'_>) -> Result<(), Error> {
        node_id_from_certificate(certificate.as_ref())
            .map(drop)
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))
    }

    fn verify_tls12(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

impl ServerCertVerifier for PeerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.verify_identity(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verify_tls12(message, certificate, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verify_tls13(message, certificate, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }
}

impl ClientCertVerifier for PeerVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.verify_identity(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verify_tls12(message, certificate, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verify_tls13(message, certificate, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }
}

pub fn host_endpoint(socket: Arc<MagicSocket>, identity: &Identity) -> Result<Endpoint> {
    endpoint(socket, Some(server_config(identity)?))
}

/// An endpoint that both answers and dials.
///
/// A guest needs both. It dials the host, and it answers the other players in
/// the room who have no way to reach the host except through this machine.
pub fn peer_endpoint(socket: Arc<MagicSocket>, identity: &Identity) -> Result<Endpoint> {
    let mut endpoint = endpoint(socket, Some(server_config(identity)?))?;
    endpoint.set_default_client_config(client_config(identity)?);
    Ok(endpoint)
}

pub fn client_endpoint(socket: Arc<MagicSocket>, identity: &Identity) -> Result<Endpoint> {
    let mut endpoint = endpoint(socket, None)?;
    endpoint.set_default_client_config(client_config(identity)?);
    Ok(endpoint)
}

pub fn server_config(identity: &Identity) -> Result<ServerConfig> {
    server_config_with_alpn(identity, ALPN)
}

fn server_config_with_alpn(identity: &Identity, alpn: &[u8]) -> Result<ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = PeerVerifier::new(provider.clone());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![identity.certificate()], identity.private_key())?;
    tls.alpn_protocols = vec![alpn.to_vec()];
    tls.max_early_data_size = u32::MAX;
    let mut config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    config.transport = transport_config();
    Ok(config)
}

pub fn client_config(identity: &Identity) -> Result<ClientConfig> {
    let node_id = identity.node_id();
    if let Some(config) = CLIENT_CONFIGS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&node_id)
    {
        return Ok(config.clone());
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = PeerVerifier::new(provider.clone());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![identity.certificate()], identity.private_key())?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.enable_early_data = true;
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(transport_config());
    Ok(CLIENT_CONFIGS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .entry(node_id)
        .or_insert(config)
        .clone())
}

fn transport_config() -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    config.keep_alive_interval(Some(Duration::from_secs(20)));
    config.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(65)).expect("65 seconds fits QUIC varint"),
    ));
    config.max_concurrent_bidi_streams(VarInt::from_u32(64));
    config.max_concurrent_uni_streams(VarInt::from_u32(0));
    config.stream_receive_window(VarInt::from_u32(STREAM_WINDOW));
    config.receive_window(VarInt::from_u32(CONNECTION_WINDOW));
    config.send_window(u64::from(CONNECTION_WINDOW));

    let mut acknowledgements = AckFrequencyConfig::default();
    acknowledgements.max_ack_delay(Some(MAX_ACK_DELAY));
    config.ack_frequency_config(Some(acknowledgements));

    // A single connection can move between direct and forwarded paths. The
    // common 1200-byte ceiling keeps every queued packet valid after a switch.
    config.initial_mtu(MAX_UDP_PAYLOAD_SIZE);
    config.min_mtu(MAX_UDP_PAYLOAD_SIZE);
    config.mtu_discovery_config(None);
    Arc::new(config)
}

fn endpoint(socket: Arc<MagicSocket>, server_config: Option<ServerConfig>) -> Result<Endpoint> {
    let mut endpoint_config = EndpointConfig::default();
    endpoint_config
        .max_udp_payload_size(MAX_UDP_PAYLOAD_SIZE)
        .context("set QUIC maximum UDP payload size")?;
    socket.mark_driven();
    Endpoint::new_with_abstract_socket(
        endpoint_config,
        server_config,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .context("create QUIC endpoint")
}

/// Derives what proves this peer's probe frames came from it.
///
/// The two nodes have just authenticated each other over this connection, so
/// its exporter is a secret they share and nobody else can reach — including
/// the room service, which never sees it. That makes it the right key for a
/// frame that travels outside the connection: probe frames ride the same UDP
/// port but none of QUIC's protection, and up to here anyone who knew a node id
/// could write one.
pub fn probe_key(connection: &quinn::Connection) -> Result<ProbeKey> {
    let mut material = [0_u8; 32];
    connection
        .export_keying_material(&mut material, ProbeKey::EXPORTER_LABEL, b"")
        .map_err(|_| anyhow::anyhow!("the QUIC connection cannot export keying material"))?;
    Ok(ProbeKey::from_exporter(&material))
}

pub fn peer_node_id(connection: &quinn::Connection) -> Result<NodeId> {
    let identity = connection
        .peer_identity()
        .context("QUIC peer did not present a certificate")?;
    let certificates = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| anyhow::anyhow!("QUIC peer identity uses an unexpected certificate type"))?;
    let certificate = certificates
        .first()
        .context("QUIC peer certificate chain is empty")?;
    node_id_from_certificate(certificate.as_ref()).context("parse QUIC peer certificate identity")
}

pub async fn accept_one(endpoint: &Endpoint) -> Result<quinn::Connection> {
    let incoming = endpoint.accept().await.context("QUIC endpoint closed")?;
    incoming.await.context("accept QUIC connection")
}

pub async fn connect_one(
    endpoint: &Endpoint,
    peer: std::net::SocketAddr,
) -> Result<quinn::Connection> {
    endpoint
        .connect(peer, "pearl.local")
        .context("start QUIC connection")?
        .await
        .context("complete QUIC connection")
}

/// An outgoing connection that either completed its handshake or can already
/// carry replay-safe early data from a cached TLS session.
pub enum ClientConnection {
    Established(quinn::Connection),
    ZeroRtt {
        connection: quinn::Connection,
        accepted: ZeroRttAccepted,
    },
}

pub async fn connect_one_0rtt(
    endpoint: &Endpoint,
    peer: std::net::SocketAddr,
    expected_peer: NodeId,
) -> Result<ClientConnection> {
    let server_name = format!("{expected_peer}.pearl.local");
    let connecting = endpoint
        .connect(peer, &server_name)
        .context("start QUIC connection")?;
    match connecting.into_0rtt() {
        Ok((connection, accepted)) => Ok(ClientConnection::ZeroRtt {
            connection,
            accepted,
        }),
        Err(connecting) => connecting
            .await
            .map(ClientConnection::Established)
            .context("complete QUIC connection"),
    }
}

impl fmt::Display for PeerVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pearl Ed25519 peer verifier")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    /// Endpoints on a dual-stack magic socket report peers in quinn's IPv6
    /// view, so compare addresses after unmapping.
    fn unmapped(address: SocketAddr) -> SocketAddr {
        match address.ip() {
            IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
                Some(ip) => SocketAddr::new(IpAddr::V4(ip), address.port()),
                None => address,
            },
            IpAddr::V4(_) => address,
        }
    }

    async fn host_at(identity: &Identity) -> (Endpoint, u16) {
        let endpoint = host_endpoint(bound_socket().await, identity).unwrap();
        let port = endpoint.local_addr().unwrap().port();
        (endpoint, port)
    }

    async fn guest_for(identity: &Identity) -> Endpoint {
        client_endpoint(bound_socket().await, identity).unwrap()
    }

    async fn bound_socket() -> Arc<MagicSocket> {
        MagicSocket::new(crate::network::SocketSet::bind(0).await.unwrap()).unwrap()
    }

    /// TLS establishes identities without judging them; the password exchange
    /// in `auth` decides who is allowed in.
    #[tokio::test]
    async fn both_sides_learn_the_other_certificate_identity() {
        let host_identity = Identity::generate().unwrap();
        let guest_identity = Identity::generate().unwrap();
        let (host, port) = host_at(&host_identity).await;
        let guest = guest_for(&guest_identity).await;
        let host_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));

        let (accepted, connected) = tokio::join!(accept_one(&host), connect_one(&guest, host_addr));
        let accepted = accepted.unwrap();
        let connected = connected.unwrap();
        assert_eq!(peer_node_id(&accepted).unwrap(), guest_identity.node_id());
        assert_eq!(peer_node_id(&connected).unwrap(), host_identity.node_id());
        assert_eq!(
            unmapped(accepted.remote_address()).ip(),
            Ipv4Addr::LOCALHOST
        );
        assert_eq!(unmapped(connected.remote_address()), host_addr);
        accepted.close(VarInt::from_u32(0), b"test complete");
        connected.close(VarInt::from_u32(0), b"test complete");
    }

    #[tokio::test]
    async fn a_different_protocol_major_is_rejected_during_handshake() {
        let host_identity = Identity::generate().unwrap();
        let guest_identity = Identity::generate().unwrap();
        let host = endpoint(
            bound_socket().await,
            Some(server_config_with_alpn(&host_identity, b"pearl/other").unwrap()),
        )
        .unwrap();
        let guest = guest_for(&guest_identity).await;
        let host_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, host.local_addr().unwrap().port()));

        let (accepted, connected) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(accept_one(&host), connect_one(&guest, host_addr))
        })
        .await
        .unwrap();
        assert!(accepted.is_err());
        assert!(connected.is_err());
    }

    /// Binding `[::]` succeeds even where IPv6 is administratively disabled
    /// (`net.ipv6.conf.all.disable_ipv6=1`), so reachability has to be proven
    /// by an actual round trip rather than by a successful bind.
    async fn ipv6_loopback_works() -> bool {
        let Ok(server) = crate::network::SocketSet::bind(0).await else {
            return false;
        };
        let Some(listener) = server.ipv6() else {
            return false;
        };
        let Ok(port) = listener.local_addr().map(|address| address.port()) else {
            return false;
        };
        let Ok(client) = tokio::net::UdpSocket::bind("[::]:0").await else {
            return false;
        };
        let target = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port);
        if client.send_to(b"pearl", target).await.is_err() {
            return false;
        }
        let mut buffer = [0_u8; 8];
        tokio::time::timeout(Duration::from_millis(500), listener.recv_from(&mut buffer))
            .await
            .is_ok_and(|result| result.is_ok())
    }

    /// The regression this endpoint model exists for: each side of a punch
    /// picks its own best path, so a host that "selected" IPv4 must still
    /// answer a guest that arrives over IPv6, and the reverse.
    #[tokio::test]
    async fn one_endpoint_answers_on_either_address_family() {
        if !ipv6_loopback_works().await {
            eprintln!("skipping: IPv6 loopback is unavailable on this machine");
            return;
        }

        let host_identity = Identity::generate().unwrap();
        let (host, port) = host_at(&host_identity).await;

        for peer in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
        ] {
            let guest_identity = Identity::generate().unwrap();
            let guest = guest_for(&guest_identity).await;
            // `join!` alone would wait for `accept_one` forever if the guest
            // never reached the host, turning a failure into a hang.
            let (accepted, connected) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(accept_one(&host), connect_one(&guest, peer))
            })
            .await
            .unwrap_or_else(|_| panic!("{peer} did not complete a handshake"));
            let accepted = accepted.expect("host accepts on either family");
            let connected = connected.expect("guest connects on either family");
            assert_eq!(peer_node_id(&connected).unwrap(), host_identity.node_id());
            accepted.close(VarInt::from_u32(0), b"test complete");
            connected.close(VarInt::from_u32(0), b"test complete");
        }
    }

    /// A peer whose certificate is not an Ed25519 self-signed certificate is
    /// still refused: the password exchange needs a stable identity to bind
    /// its confirmation to.
    #[test]
    fn refuses_a_certificate_that_is_not_ed25519() {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = PeerVerifier::new(provider);
        let junk = CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x00]);
        assert!(verifier.verify_identity(&junk).is_err());
    }
}
