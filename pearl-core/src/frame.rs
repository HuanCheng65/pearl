//! The path-layer probe frame from DESIGN §5.2.
//!
//! It lives beside the magic socket rather than inside the punching code
//! because the socket is what has to recognise these frames: they arrive on
//! the same UDP port as QUIC traffic and must be pulled out before quinn sees
//! them.

use subtle::ConstantTimeEq;

use crate::identity::NodeId;

/// The first byte is deliberately outside anything QUIC can put on the wire.
///
/// Every QUIC packet carries the fixed bit (`0x40`) set in its first byte, and
/// header protection never touches it, so a leading byte with that bit clear
/// cannot be a QUIC packet however the connection ids fall. The previous magic
/// began with `'P'` (`0x50`), which is a perfectly legal short-header first
/// byte — a connection whose id happened to start `RL1` would have had its
/// same-sized packets quietly eaten by the path layer, and the symptom would
/// have been unexplained loss on one connection in millions.
///
/// The trailing `PR2` is the frame version. It changed when the authentication
/// tag below was added, on the same reasoning as the ALPN and the
/// authentication frames: a format that cannot be parsed by an older build
/// should not be reachable by one.
pub const MAGIC: [u8; 4] = [0x0f, b'P', b'R', b'2'];

/// Everything the tag covers: the magic, the kind, both node ids and the
/// transaction id.
const SIGNED_LEN: usize = 77;
/// Truncated HMAC-SHA256. Sixteen bytes is far past what forging one online is
/// worth against a peer that answers a few probes a second.
const TAG_LEN: usize = 16;
pub const FRAME_LEN: usize = SIGNED_LEN + TAG_LEN;

const PING: u8 = 1;
const PONG: u8 = 2;

/// Proof that a probe frame came from the peer it names.
///
/// Derived from the authenticated QUIC connection the two nodes already share,
/// which is what makes it free: no new handshake, no new message, and nothing
/// to trust that the connection did not already establish. The room password
/// deliberately does not appear here — six digits would be recoverable offline
/// from a single captured frame, which is the exact attack the password
/// exchange exists to prevent.
#[derive(Clone)]
pub struct ProbeKey(ring::hmac::Key);

impl ProbeKey {
    /// The label keeps this key separate from every other use of the same
    /// connection's exporter.
    pub const EXPORTER_LABEL: &'static [u8] = b"pearl probe frame v2";

    pub fn from_exporter(material: &[u8; 32]) -> Self {
        Self(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, material))
    }

    fn tag(&self, signed: &[u8]) -> [u8; TAG_LEN] {
        let full = ring::hmac::sign(&self.0, signed);
        let mut tag = [0_u8; TAG_LEN];
        tag.copy_from_slice(&full.as_ref()[..TAG_LEN]);
        tag
    }
}

impl std::fmt::Debug for ProbeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProbeKey(..)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    Ping,
    Pong,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeFrame {
    pub kind: FrameKind,
    pub source: NodeId,
    pub destination: NodeId,
    pub transaction_id: u64,
}

impl ProbeFrame {
    pub fn ping(source: NodeId, destination: NodeId, transaction_id: u64) -> Self {
        Self {
            kind: FrameKind::Ping,
            source,
            destination,
            transaction_id,
        }
    }

    /// The reply that goes back to whoever sent `self`, over the same path.
    pub fn pong(&self, local: NodeId) -> Self {
        Self {
            kind: FrameKind::Pong,
            source: local,
            destination: self.source,
            transaction_id: self.transaction_id,
        }
    }

    /// Writes the frame, tagged when there is a key to tag it with.
    ///
    /// There is none until the two nodes share an authenticated connection, so
    /// the frames a punch is made of go out untagged. That is the one window
    /// where it costs little: a forged frame there can spoil a punch, which
    /// already retries, but there is no established session for it to steal.
    pub fn encode(self, key: Option<&ProbeKey>) -> [u8; FRAME_LEN] {
        let mut bytes = [0_u8; FRAME_LEN];
        bytes[0..4].copy_from_slice(&MAGIC);
        bytes[4] = match self.kind {
            FrameKind::Ping => PING,
            FrameKind::Pong => PONG,
        };
        bytes[5..37].copy_from_slice(self.source.as_bytes());
        bytes[37..69].copy_from_slice(self.destination.as_bytes());
        bytes[69..77].copy_from_slice(&self.transaction_id.to_be_bytes());
        if let Some(key) = key {
            let tag = key.tag(&bytes[..SIGNED_LEN]);
            bytes[SIGNED_LEN..].copy_from_slice(&tag);
        }
        bytes
    }

    /// The node a frame claims to have come from.
    ///
    /// Read before anything is trusted, because finding the key the tag has to
    /// check out against needs to know whose frame this says it is. A frame
    /// that lies here simply names a key it cannot produce a tag for.
    pub fn peek_source(bytes: &[u8]) -> Option<NodeId> {
        if bytes.len() != FRAME_LEN || bytes[0..4] != MAGIC {
            return None;
        }
        NodeId::from_public_key(&bytes[5..37]).ok()
    }

    /// Reads a frame back, and says whether its tag checked out.
    ///
    /// The two answers are separate because the caller decides what an untagged
    /// frame is worth: before a peer has ever been heard from with a tag it is
    /// all there is, and after that it is worthless. Deciding here would either
    /// break punching or leave the decision to whoever sent the frame.
    pub fn decode(bytes: &[u8], key: Option<&ProbeKey>) -> Option<(Self, bool)> {
        if bytes.len() != FRAME_LEN || bytes[0..4] != MAGIC {
            return None;
        }
        let kind = match bytes[4] {
            PING => FrameKind::Ping,
            PONG => FrameKind::Pong,
            _ => return None,
        };
        let frame = Self {
            kind,
            source: NodeId::from_public_key(&bytes[5..37]).ok()?,
            destination: NodeId::from_public_key(&bytes[37..69]).ok()?,
            transaction_id: u64::from_be_bytes(bytes[69..77].try_into().ok()?),
        };
        let authenticated = key.is_some_and(|key| {
            // Constant time: a comparison that stops at the first wrong byte
            // hands back one byte of the tag per round of guessing.
            bool::from(key.tag(&bytes[..SIGNED_LEN]).ct_eq(&bytes[SIGNED_LEN..]))
        });
        Some((frame, authenticated))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    fn key(seed: u8) -> ProbeKey {
        ProbeKey::from_exporter(&[seed; 32])
    }

    #[test]
    fn probe_frame_round_trips() {
        let source = Identity::generate().unwrap().node_id();
        let destination = Identity::generate().unwrap().node_id();
        let frame = ProbeFrame::ping(source, destination, 42);
        assert_eq!(
            ProbeFrame::decode(&frame.encode(None), None),
            Some((frame, false)),
        );
    }

    /// The whole point of the tag: a frame that names a peer is not evidence it
    /// came from one. Only the node that shares the peer's authenticated
    /// connection can produce a tag that checks out, so an address learned from
    /// a tagged frame is proven and one learned from an untagged frame is a
    /// guess.
    #[test]
    fn only_the_peers_own_key_produces_a_tag_that_checks_out() {
        let source = Identity::generate().unwrap().node_id();
        let destination = Identity::generate().unwrap().node_id();
        let frame = ProbeFrame::ping(source, destination, 42);
        let signed = frame.encode(Some(&key(1)));

        assert_eq!(
            ProbeFrame::decode(&signed, Some(&key(1))),
            Some((frame, true)),
        );
        assert_eq!(
            ProbeFrame::decode(&signed, Some(&key(2))),
            Some((frame, false)),
            "another connection's key must not authenticate this frame",
        );
        assert_eq!(
            ProbeFrame::decode(&frame.encode(None), Some(&key(1))),
            Some((frame, false)),
            "an untagged frame is never authenticated",
        );
    }

    /// A tag that covers only part of the frame lets the rest be rewritten in
    /// flight, which for this frame would mean redirecting an answer.
    #[test]
    fn the_tag_covers_every_field() {
        let source = Identity::generate().unwrap().node_id();
        let destination = Identity::generate().unwrap().node_id();
        let signed = ProbeFrame::ping(source, destination, 42).encode(Some(&key(1)));

        for byte in 0..SIGNED_LEN {
            let mut tampered = signed;
            tampered[byte] ^= 0x01;
            let decoded = ProbeFrame::decode(&tampered, Some(&key(1)));
            assert!(
                decoded.is_none_or(|(_, authenticated)| !authenticated),
                "byte {byte} could be changed without breaking the tag",
            );
        }
    }

    /// Probe frames share a port with QUIC, so a magic that QUIC could produce
    /// would hide someone's packets from quinn at random.
    #[test]
    fn the_magic_is_not_something_quic_can_send() {
        assert_eq!(
            MAGIC[0] & 0x40,
            0,
            "QUIC always sets the fixed bit, and header protection never hides it",
        );
        assert_eq!(MAGIC[0] & 0x80, 0, "nor is it a long header");
    }

    #[test]
    fn a_pong_answers_the_sender_with_the_same_transaction() {
        let source = Identity::generate().unwrap().node_id();
        let local = Identity::generate().unwrap().node_id();
        let ping = ProbeFrame::ping(source, local, 7);
        let pong = ping.pong(local);
        assert_eq!(pong.kind, FrameKind::Pong);
        assert_eq!(pong.source, local);
        assert_eq!(pong.destination, source);
        assert_eq!(pong.transaction_id, 7);
    }

    #[test]
    fn rejects_frames_that_are_not_probes() {
        assert!(ProbeFrame::decode(b"not a pearl probe frame", None).is_none());
        let mut bytes = [0_u8; FRAME_LEN];
        bytes[0..4].copy_from_slice(&MAGIC);
        bytes[4] = 99;
        assert!(ProbeFrame::decode(&bytes, None).is_none());
    }
}
