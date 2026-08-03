use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, EndpointConfig, ServerConfig, TransportConfig, VarInt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};

use crate::identity::{Identity, NodeId, node_id_from_certificate};
use crate::invite::HostFingerprint;
use crate::magicsock::MagicSocket;
use crate::network::SocketSet;

const ALPN: &[u8] = b"pearl/1";
const MAX_UDP_PAYLOAD_SIZE: u16 = 1_200;

#[derive(Debug, Clone, Copy)]
pub enum HostIdentity {
    Fingerprint(HostFingerprint),
    SignalServer(NodeId),
}

#[derive(Debug, Clone, Copy)]
enum PeerExpectation {
    AnyEd25519,
    NodeId(NodeId),
    Fingerprint(HostFingerprint),
}

#[derive(Debug)]
struct PeerVerifier {
    expected: PeerExpectation,
    provider: Arc<CryptoProvider>,
}

impl PeerVerifier {
    fn new(expected: PeerExpectation, provider: Arc<CryptoProvider>) -> Arc<Self> {
        Arc::new(Self { expected, provider })
    }

    fn verify_identity(&self, certificate: &CertificateDer<'_>) -> Result<(), Error> {
        let actual = node_id_from_certificate(certificate.as_ref())
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let accepted = match self.expected {
            PeerExpectation::AnyEd25519 => true,
            PeerExpectation::NodeId(expected) => actual == expected,
            PeerExpectation::Fingerprint(expected) => {
                HostFingerprint::from_node_id(actual) == expected
            }
        };
        if accepted {
            Ok(())
        } else {
            Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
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

pub fn host_endpoint(sockets: SocketSet, identity: &Identity) -> Result<Endpoint> {
    endpoint(sockets, Some(server_config(identity)?))
}

pub fn client_endpoint(
    sockets: SocketSet,
    identity: &Identity,
    expected_host: HostIdentity,
) -> Result<Endpoint> {
    let mut endpoint = endpoint(sockets, None)?;
    endpoint.set_default_client_config(client_config(identity, expected_host)?);
    Ok(endpoint)
}

pub fn server_config(identity: &Identity) -> Result<ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = PeerVerifier::new(PeerExpectation::AnyEd25519, provider.clone());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![identity.certificate()], identity.private_key())?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    config.transport = transport_config();
    Ok(config)
}

pub fn client_config(identity: &Identity, expected_host: HostIdentity) -> Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let expected = match expected_host {
        HostIdentity::Fingerprint(fingerprint) => PeerExpectation::Fingerprint(fingerprint),
        HostIdentity::SignalServer(node_id) => PeerExpectation::NodeId(node_id),
    };
    let verifier = PeerVerifier::new(expected, provider.clone());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![identity.certificate()], identity.private_key())?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(transport_config());
    Ok(config)
}

fn transport_config() -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    config.keep_alive_interval(Some(Duration::from_secs(20)));
    config.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(65)).expect("65 seconds fits QUIC varint"),
    ));
    config.max_concurrent_bidi_streams(VarInt::from_u32(64));
    config.max_concurrent_uni_streams(VarInt::from_u32(0));
    config.initial_mtu(MAX_UDP_PAYLOAD_SIZE);
    config.min_mtu(MAX_UDP_PAYLOAD_SIZE);
    config.mtu_discovery_config(None);
    Arc::new(config)
}

fn endpoint(sockets: SocketSet, server_config: Option<ServerConfig>) -> Result<Endpoint> {
    let socket = MagicSocket::new(sockets).context("build the magic socket for QUIC")?;
    let mut endpoint_config = EndpointConfig::default();
    endpoint_config
        .max_udp_payload_size(MAX_UDP_PAYLOAD_SIZE)
        .context("set QUIC maximum UDP payload size")?;
    Endpoint::new_with_abstract_socket(
        endpoint_config,
        server_config,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .context("create QUIC endpoint")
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
        let sockets = SocketSet::bind(0).await.unwrap();
        let endpoint = host_endpoint(sockets, identity).unwrap();
        let port = endpoint.local_addr().unwrap().port();
        (endpoint, port)
    }

    async fn guest_for(identity: &Identity, expected_host: HostIdentity) -> Endpoint {
        let sockets = SocketSet::bind(0).await.unwrap();
        client_endpoint(sockets, identity, expected_host).unwrap()
    }

    #[tokio::test]
    async fn authenticates_a_fingerprinted_host_and_ed25519_guest() {
        let host_identity = Identity::generate().unwrap();
        let guest_identity = Identity::generate().unwrap();
        let (host, port) = host_at(&host_identity).await;
        let guest = guest_for(
            &guest_identity,
            HostIdentity::Fingerprint(HostFingerprint::from_node_id(host_identity.node_id())),
        )
        .await;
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

    /// Binding `[::]` succeeds even where IPv6 is administratively disabled
    /// (`net.ipv6.conf.all.disable_ipv6=1`), so reachability has to be proven
    /// by an actual round trip rather than by a successful bind.
    async fn ipv6_loopback_works() -> bool {
        let Ok(server) = SocketSet::bind(0).await else {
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
        let expected =
            HostIdentity::Fingerprint(HostFingerprint::from_node_id(host_identity.node_id()));

        for peer in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
        ] {
            let guest_identity = Identity::generate().unwrap();
            let guest = guest_for(&guest_identity, expected).await;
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

    #[tokio::test]
    async fn rejects_a_host_with_the_wrong_fingerprint() {
        let host_identity = Identity::generate().unwrap();
        let guest_identity = Identity::generate().unwrap();
        let other_identity = Identity::generate().unwrap();
        let (host, port) = host_at(&host_identity).await;
        let guest = guest_for(
            &guest_identity,
            HostIdentity::Fingerprint(HostFingerprint::from_node_id(other_identity.node_id())),
        )
        .await;
        let host_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));

        let (accepted, connected) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(accept_one(&host), connect_one(&guest, host_addr))
        })
        .await
        .unwrap();
        assert!(accepted.is_err());
        assert!(connected.is_err());
    }
}
