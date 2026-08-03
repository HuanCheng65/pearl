use std::fmt;
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use data_encoding::BASE32_NOPAD;
use ring::digest::{SHA256, digest};

use crate::identity::NodeId;

const INVITE_SCHEME: &str = "pearl://";
const ROOM_SECRET_LEN: usize = 16;
const HOST_FINGERPRINT_LEN: usize = 32;
const INVITE_PAYLOAD_LEN: usize = ROOM_SECRET_LEN + HOST_FINGERPRINT_LEN;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RoomSecret([u8; ROOM_SECRET_LEN]);

impl RoomSecret {
    pub fn random() -> Self {
        Self(rand::random())
    }

    pub fn from_bytes(bytes: [u8; ROOM_SECRET_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; ROOM_SECRET_LEN] {
        &self.0
    }
}

impl fmt::Debug for RoomSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RoomSecret(<redacted>)")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HostFingerprint([u8; HOST_FINGERPRINT_LEN]);

impl HostFingerprint {
    pub fn from_node_id(node_id: NodeId) -> Self {
        let value = digest(&SHA256, node_id.as_bytes());
        Self(
            value
                .as_ref()
                .try_into()
                .expect("SHA-256 produces 32 bytes"),
        )
    }

    pub fn from_bytes(bytes: [u8; HOST_FINGERPRINT_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; HOST_FINGERPRINT_LEN] {
        &self.0
    }
}

impl fmt::Debug for HostFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for HostFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&BASE32_NOPAD.encode(&self.0).to_ascii_lowercase())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Invite {
    code: String,
    room_secret: RoomSecret,
    host_fingerprint: HostFingerprint,
}

impl Invite {
    pub fn generate(code: String, host: NodeId) -> Result<Self> {
        validate_room_code(&code)?;
        Ok(Self {
            code,
            room_secret: RoomSecret::random(),
            host_fingerprint: HostFingerprint::from_node_id(host),
        })
    }

    pub fn from_parts(
        code: String,
        room_secret: RoomSecret,
        host_fingerprint: HostFingerprint,
    ) -> Result<Self> {
        validate_room_code(&code)?;
        Ok(Self {
            code,
            room_secret,
            host_fingerprint,
        })
    }

    pub fn code(&self) -> &str {
        &self.code
    }

    pub fn room_secret(&self) -> RoomSecret {
        self.room_secret
    }

    pub fn host_fingerprint(&self) -> HostFingerprint {
        self.host_fingerprint
    }
}

impl fmt::Debug for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invite")
            .field("code", &self.code)
            .field("host_fingerprint", &self.host_fingerprint)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut payload = [0_u8; INVITE_PAYLOAD_LEN];
        payload[..ROOM_SECRET_LEN].copy_from_slice(self.room_secret.as_bytes());
        payload[ROOM_SECRET_LEN..].copy_from_slice(self.host_fingerprint.as_bytes());
        let encoded = BASE32_NOPAD.encode(&payload).to_ascii_lowercase();
        write!(f, "{INVITE_SCHEME}{}#{encoded}", self.code)
    }
}

impl FromStr for Invite {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let invite = value
            .strip_prefix(INVITE_SCHEME)
            .context("secure invite must start with pearl://")?;
        let (code, encoded) = invite
            .split_once('#')
            .context("secure invite must contain a fragment")?;
        validate_room_code(code)?;
        if encoded.contains('#') {
            bail!("secure invite contains multiple fragments");
        }
        let payload = BASE32_NOPAD
            .decode(encoded.to_ascii_uppercase().as_bytes())
            .context("secure invite fragment contains invalid base32")?;
        let payload: [u8; INVITE_PAYLOAD_LEN] = payload
            .try_into()
            .map_err(|_| anyhow::anyhow!("secure invite fragment must encode 48 bytes"))?;
        let room_secret = RoomSecret::from_bytes(
            payload[..ROOM_SECRET_LEN]
                .try_into()
                .expect("room secret slice has fixed length"),
        );
        let host_fingerprint = HostFingerprint::from_bytes(
            payload[ROOM_SECRET_LEN..]
                .try_into()
                .expect("fingerprint slice has fixed length"),
        );
        Self::from_parts(code.to_owned(), room_secret, host_fingerprint)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum JoinTarget {
    Secure(Invite),
    Code(String),
}

impl JoinTarget {
    pub fn code(&self) -> &str {
        match self {
            Self::Secure(invite) => invite.code(),
            Self::Code(code) => code,
        }
    }

    pub fn invite(&self) -> Option<&Invite> {
        match self {
            Self::Secure(invite) => Some(invite),
            Self::Code(_) => None,
        }
    }
}

impl fmt::Debug for JoinTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Secure(invite) => f.debug_tuple("Secure").field(invite).finish(),
            Self::Code(code) => f.debug_tuple("Code").field(code).finish(),
        }
    }
}

impl FromStr for JoinTarget {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        if value.starts_with(INVITE_SCHEME) {
            return value.parse().map(Self::Secure);
        }
        validate_room_code(value)?;
        Ok(Self::Code(value.to_owned()))
    }
}

fn validate_room_code(code: &str) -> Result<()> {
    if code.len() == 6 && code.bytes().all(|byte| byte.is_ascii_digit()) {
        Ok(())
    } else {
        bail!("room code must contain six digits")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    #[test]
    fn secure_invite_round_trips() {
        let identity = Identity::generate().unwrap();
        let invite = Invite::from_parts(
            "483920".to_owned(),
            RoomSecret::from_bytes([7; 16]),
            HostFingerprint::from_node_id(identity.node_id()),
        )
        .unwrap();
        let encoded = invite.to_string();
        assert!(encoded.starts_with("pearl://483920#"));
        assert_eq!(encoded.parse::<Invite>().unwrap(), invite);
    }

    #[test]
    fn join_target_accepts_code_and_secure_invite() {
        assert!(matches!(
            "483920".parse::<JoinTarget>().unwrap(),
            JoinTarget::Code(code) if code == "483920"
        ));
        let identity = Identity::generate().unwrap();
        let invite = Invite::generate("483920".to_owned(), identity.node_id()).unwrap();
        assert!(matches!(
            invite.to_string().parse::<JoinTarget>().unwrap(),
            JoinTarget::Secure(_)
        ));
    }

    #[test]
    fn rejects_truncated_invite_payload() {
        assert!("pearl://483920#aaaa".parse::<Invite>().is_err());
    }
}
