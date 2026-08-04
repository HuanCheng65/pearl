//! The path-layer probe frame from DESIGN §5.2.
//!
//! It lives beside the magic socket rather than inside the punching code
//! because the socket is what has to recognise these frames: they arrive on
//! the same UDP port as QUIC traffic and must be pulled out before quinn sees
//! them.

use crate::identity::NodeId;

pub const MAGIC: [u8; 4] = *b"PRL1";
pub const FRAME_LEN: usize = 77;

const PING: u8 = 1;
const PONG: u8 = 2;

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

    pub fn encode(self) -> [u8; FRAME_LEN] {
        let mut bytes = [0_u8; FRAME_LEN];
        bytes[0..4].copy_from_slice(&MAGIC);
        bytes[4] = match self.kind {
            FrameKind::Ping => PING,
            FrameKind::Pong => PONG,
        };
        bytes[5..37].copy_from_slice(self.source.as_bytes());
        bytes[37..69].copy_from_slice(self.destination.as_bytes());
        bytes[69..77].copy_from_slice(&self.transaction_id.to_be_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != FRAME_LEN || bytes[0..4] != MAGIC {
            return None;
        }
        let kind = match bytes[4] {
            PING => FrameKind::Ping,
            PONG => FrameKind::Pong,
            _ => return None,
        };
        Some(Self {
            kind,
            source: NodeId::from_public_key(&bytes[5..37]).ok()?,
            destination: NodeId::from_public_key(&bytes[37..69]).ok()?,
            transaction_id: u64::from_be_bytes(bytes[69..77].try_into().ok()?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    #[test]
    fn probe_frame_round_trips() {
        let source = Identity::generate().unwrap().node_id();
        let destination = Identity::generate().unwrap().node_id();
        let frame = ProbeFrame::ping(source, destination, 42);
        assert_eq!(ProbeFrame::decode(&frame.encode()), Some(frame));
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
        assert!(ProbeFrame::decode(b"not a pearl probe frame").is_none());
        let mut bytes = [0_u8; FRAME_LEN];
        bytes[0..4].copy_from_slice(&MAGIC);
        bytes[4] = 99;
        assert!(ProbeFrame::decode(&bytes).is_none());
    }
}
