use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::{UdpSocket, lookup_host};
use tokio::time::timeout;

const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const MAGIC_COOKIE: u32 = 0x2112_A442;
const MAPPED_ADDRESS: u16 = 0x0001;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;
/// How long to wait before repeating a binding request.
///
/// Comfortably inside the caller's own timeout, so the repeat is a second
/// chance rather than a second query nobody waits for.
const RETRANSMIT_AFTER: Duration = Duration::from_millis(250);

const HEADER_LEN: usize = 20;

#[derive(Debug)]
pub enum StunError {
    Io(io::Error),
    Resolve(String),
    Timeout,
    Protocol(&'static str),
    TransactionMismatch,
    MissingMappedAddress,
}

impl StunError {
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Timeout)
    }
}

impl fmt::Display for StunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::Resolve(server) => write!(f, "could not resolve STUN server {server}"),
            Self::Timeout => write!(f, "STUN request timed out"),
            Self::Protocol(message) => write!(f, "invalid STUN response: {message}"),
            Self::TransactionMismatch => write!(f, "STUN transaction ID mismatch"),
            Self::MissingMappedAddress => write!(f, "STUN response has no mapped address"),
        }
    }
}

impl std::error::Error for StunError {}

impl From<io::Error> for StunError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

pub fn binding_request(transaction_id: [u8; 12]) -> [u8; HEADER_LEN] {
    let mut request = [0_u8; HEADER_LEN];
    request[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    request[2..4].copy_from_slice(&0_u16.to_be_bytes());
    request[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    request[8..20].copy_from_slice(&transaction_id);
    request
}

pub fn parse_binding_response(
    packet: &[u8],
    expected_transaction_id: [u8; 12],
) -> Result<SocketAddr, StunError> {
    if packet.len() < HEADER_LEN {
        return Err(StunError::Protocol("header is truncated"));
    }

    let message_type = u16::from_be_bytes([packet[0], packet[1]]);
    if message_type != BINDING_SUCCESS {
        return Err(StunError::Protocol(
            "message is not a binding success response",
        ));
    }

    let payload_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let declared_len = HEADER_LEN
        .checked_add(payload_len)
        .ok_or(StunError::Protocol("message length overflow"))?;
    if packet.len() < declared_len {
        return Err(StunError::Protocol("attribute payload is truncated"));
    }

    let cookie = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if cookie != MAGIC_COOKIE {
        return Err(StunError::Protocol("magic cookie mismatch"));
    }
    if packet[8..20] != expected_transaction_id {
        return Err(StunError::TransactionMismatch);
    }

    let mut mapped = None;
    let mut cursor = HEADER_LEN;
    while cursor < declared_len {
        if cursor + 4 > declared_len {
            return Err(StunError::Protocol("attribute header is truncated"));
        }
        let attribute_type = u16::from_be_bytes([packet[cursor], packet[cursor + 1]]);
        let attribute_len = u16::from_be_bytes([packet[cursor + 2], packet[cursor + 3]]) as usize;
        let value_start = cursor + 4;
        let value_end = value_start
            .checked_add(attribute_len)
            .ok_or(StunError::Protocol("attribute length overflow"))?;
        if value_end > declared_len {
            return Err(StunError::Protocol("attribute value is truncated"));
        }

        if attribute_type == XOR_MAPPED_ADDRESS {
            return parse_address(
                &packet[value_start..value_end],
                true,
                expected_transaction_id,
            );
        }
        if attribute_type == MAPPED_ADDRESS {
            mapped = Some(parse_address(
                &packet[value_start..value_end],
                false,
                expected_transaction_id,
            )?);
        }

        let padded_len = (attribute_len + 3) & !3;
        cursor = value_start
            .checked_add(padded_len)
            .ok_or(StunError::Protocol("attribute padding overflow"))?;
    }

    mapped.ok_or(StunError::MissingMappedAddress)
}

fn parse_address(
    value: &[u8],
    xor: bool,
    transaction_id: [u8; 12],
) -> Result<SocketAddr, StunError> {
    if value.len() < 4 || value[0] != 0 {
        return Err(StunError::Protocol("mapped address header is invalid"));
    }

    let encoded_port = u16::from_be_bytes([value[2], value[3]]);
    let port = if xor {
        encoded_port ^ ((MAGIC_COOKIE >> 16) as u16)
    } else {
        encoded_port
    };

    match value[1] {
        0x01 => {
            if value.len() != 8 {
                return Err(StunError::Protocol(
                    "IPv4 mapped address has invalid length",
                ));
            }
            let mut octets = [value[4], value[5], value[6], value[7]];
            if xor {
                let mask = MAGIC_COOKIE.to_be_bytes();
                for (octet, mask_byte) in octets.iter_mut().zip(mask) {
                    *octet ^= mask_byte;
                }
            }
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        0x02 => {
            if value.len() != 20 {
                return Err(StunError::Protocol(
                    "IPv6 mapped address has invalid length",
                ));
            }
            let mut octets = <[u8; 16]>::try_from(&value[4..20])
                .map_err(|_| StunError::Protocol("IPv6 mapped address is truncated"))?;
            if xor {
                let mut mask = [0_u8; 16];
                mask[0..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
                mask[4..16].copy_from_slice(&transaction_id);
                for (octet, mask_byte) in octets.iter_mut().zip(mask) {
                    *octet ^= mask_byte;
                }
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => Err(StunError::Protocol("mapped address family is unsupported")),
    }
}

/// Somewhere a binding request can be sent from and its answer read back.
///
/// A mapping is only meaningful for the port it was observed from, so
/// re-probing an established session has to reuse that session's socket rather
/// than open a scratch one. That socket is shared with QUIC, which means its
/// responses arrive through a demultiplexer rather than a plain `recv_from`;
/// this is what lets both spellings drive the same query code.
pub trait StunSocket {
    fn is_ipv4(&self) -> bool;
    fn send(
        &mut self,
        payload: &[u8],
        target: SocketAddr,
    ) -> impl Future<Output = io::Result<()>> + Send;
    fn recv(&mut self) -> impl Future<Output = io::Result<(Vec<u8>, SocketAddr)>> + Send;
}

impl StunSocket for &UdpSocket {
    fn is_ipv4(&self) -> bool {
        self.local_addr().is_ok_and(|address| address.is_ipv4())
    }

    async fn send(&mut self, payload: &[u8], target: SocketAddr) -> io::Result<()> {
        UdpSocket::send_to(self, payload, target).await.map(drop)
    }

    async fn recv(&mut self) -> io::Result<(Vec<u8>, SocketAddr)> {
        let mut packet = [0_u8; 2048];
        let (len, source) = self.recv_from(&mut packet).await?;
        Ok((packet[..len].to_vec(), source))
    }
}

pub async fn query<S: StunSocket>(
    socket: &mut S,
    server: &str,
    request_timeout: Duration,
) -> Result<SocketAddr, StunError> {
    timeout(request_timeout, query_within_deadline(socket, server))
        .await
        .map_err(|_| StunError::Timeout)?
}

async fn query_within_deadline<S: StunSocket>(
    socket: &mut S,
    server: &str,
) -> Result<SocketAddr, StunError> {
    let socket_is_ipv4 = socket.is_ipv4();
    let address = lookup_host(server)
        .await
        .map_err(StunError::Io)?
        .find(|address| address.is_ipv4() == socket_is_ipv4)
        .ok_or_else(|| StunError::Resolve(server.to_owned()))?;
    query_address(socket, address).await
}

async fn query_address<S: StunSocket>(
    socket: &mut S,
    server: SocketAddr,
) -> Result<SocketAddr, StunError> {
    let transaction_id = rand::random::<[u8; 12]>();
    let request = binding_request(transaction_id);
    socket.send(&request, server).await?;

    // One repeat, because a single lost datagram should not cost a server.
    // Losing two of five leaves the NAT unclassified, and an unclassified NAT
    // skips the birthday phase entirely — so on a lossy link a player quietly
    // loses the one thing that gets them through a symmetric NAT.
    let answered = timeout(RETRANSMIT_AFTER, listen_for(socket, server, transaction_id)).await;
    match answered {
        Ok(result) => result,
        Err(_) => {
            socket.send(&request, server).await?;
            listen_for(socket, server, transaction_id).await
        }
    }
}

/// Reads until this query's own answer arrives, ignoring anything else sharing
/// the socket.
async fn listen_for<S: StunSocket>(
    socket: &mut S,
    server: SocketAddr,
    transaction_id: [u8; 12],
) -> Result<SocketAddr, StunError> {
    loop {
        let (packet, source) = socket.recv().await?;
        if source != server {
            continue;
        }
        match parse_binding_response(&packet, transaction_id) {
            Err(StunError::TransactionMismatch) => continue,
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response_with_attribute(
        transaction_id: [u8; 12],
        attribute_type: u16,
        value: &[u8],
    ) -> Vec<u8> {
        let padded_len = (value.len() + 3) & !3;
        let mut response = vec![0_u8; HEADER_LEN + 4 + padded_len];
        response[0..2].copy_from_slice(&BINDING_SUCCESS.to_be_bytes());
        response[2..4].copy_from_slice(&((4 + padded_len) as u16).to_be_bytes());
        response[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
        response[8..20].copy_from_slice(&transaction_id);
        response[20..22].copy_from_slice(&attribute_type.to_be_bytes());
        response[22..24].copy_from_slice(&(value.len() as u16).to_be_bytes());
        response[24..24 + value.len()].copy_from_slice(value);
        response
    }

    #[test]
    fn creates_a_valid_binding_request() {
        let transaction_id = [7_u8; 12];
        let request = binding_request(transaction_id);
        assert_eq!(&request[0..2], &BINDING_REQUEST.to_be_bytes());
        assert_eq!(&request[2..4], &[0, 0]);
        assert_eq!(&request[4..8], &MAGIC_COOKIE.to_be_bytes());
        assert_eq!(&request[8..20], &transaction_id);
    }

    #[test]
    fn parses_an_xor_mapped_ipv4_address() {
        let transaction_id = [3_u8; 12];
        let expected = SocketAddr::from(([203, 0, 113, 9], 52_801));
        let cookie = MAGIC_COOKIE.to_be_bytes();
        let ip = expected
            .ip()
            .to_string()
            .parse::<Ipv4Addr>()
            .unwrap()
            .octets();
        let port = expected.port() ^ ((MAGIC_COOKIE >> 16) as u16);
        let value = [
            0,
            1,
            port.to_be_bytes()[0],
            port.to_be_bytes()[1],
            ip[0] ^ cookie[0],
            ip[1] ^ cookie[1],
            ip[2] ^ cookie[2],
            ip[3] ^ cookie[3],
        ];
        let response = response_with_attribute(transaction_id, XOR_MAPPED_ADDRESS, &value);
        assert_eq!(
            parse_binding_response(&response, transaction_id).unwrap(),
            expected
        );
    }

    #[test]
    fn parses_an_xor_mapped_ipv6_address() {
        let transaction_id = [11_u8; 12];
        let ip: Ipv6Addr = "2001:db8:1::42".parse().unwrap();
        let expected = SocketAddr::new(IpAddr::V6(ip), 41_641);
        let port = expected.port() ^ ((MAGIC_COOKIE >> 16) as u16);
        let mut mask = [0_u8; 16];
        mask[0..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
        mask[4..16].copy_from_slice(&transaction_id);
        let mut value = vec![0, 2, port.to_be_bytes()[0], port.to_be_bytes()[1]];
        value.extend(
            ip.octets()
                .into_iter()
                .zip(mask)
                .map(|(byte, key)| byte ^ key),
        );
        let response = response_with_attribute(transaction_id, XOR_MAPPED_ADDRESS, &value);
        assert_eq!(
            parse_binding_response(&response, transaction_id).unwrap(),
            expected
        );
    }

    #[test]
    fn falls_back_to_the_plain_mapped_address() {
        let transaction_id = [5_u8; 12];
        let value = [0, 1, 0x9c, 0x40, 198, 51, 100, 17];
        let response = response_with_attribute(transaction_id, MAPPED_ADDRESS, &value);
        assert_eq!(
            parse_binding_response(&response, transaction_id).unwrap(),
            SocketAddr::from(([198, 51, 100, 17], 40_000))
        );
    }

    #[test]
    fn rejects_a_mismatched_transaction() {
        let response = response_with_attribute([1_u8; 12], XOR_MAPPED_ADDRESS, &[0; 8]);
        assert!(matches!(
            parse_binding_response(&response, [2_u8; 12]),
            Err(StunError::TransactionMismatch)
        ));
    }

    #[test]
    fn rejects_a_truncated_packet() {
        assert!(matches!(
            parse_binding_response(&[0; 10], [0; 12]),
            Err(StunError::Protocol("header is truncated"))
        ));
    }
}
