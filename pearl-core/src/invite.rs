//! The invitation, as the two six-digit numbers a player reads out loud.
//!
//! DESIGN §3.2: an invitation is a room code and a room password. The code is
//! sent to the signaling service to address a room; the password never leaves
//! the two machines and is what the peers actually authenticate each other
//! with. Both are six digits, so the whole thing is twelve digits a person can
//! say over voice chat or type on a phone.
//!
//! Links exist only to save typing. `pearl://483920/517304` carries exactly
//! the same two numbers, and is exactly as secure — there is no such thing as
//! a "more secure" invitation here.

use std::fmt;
use std::str::FromStr;

use anyhow::{Result, bail};

const INVITE_SCHEME: &str = "pearl://";
const DIGITS: usize = 6;
const PASSWORD_SPACE: u32 = 1_000_000;

/// The shared secret behind an invitation.
///
/// Six digits is only enough because guessing is online and bounded: the host
/// stops accepting connections after a handful of failures, so an attacker
/// gets a handful of tries out of a million rather than an offline search.
/// That is why this must never be sent to the signaling service, and why every
/// room generates a fresh one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RoomPassword(u32);

impl RoomPassword {
    pub fn random() -> Self {
        Self(rand::random::<u32>() % PASSWORD_SPACE)
    }

    /// Fails outside the six-digit range, so a password can never be built
    /// from a value that would print as something the peer cannot type.
    pub fn from_u32(value: u32) -> Result<Self> {
        if value >= PASSWORD_SPACE {
            bail!("room password must be a six-digit number");
        }
        Ok(Self(value))
    }

    /// The exact bytes both sides feed to the key exchange.
    pub fn as_bytes(&self) -> [u8; DIGITS] {
        let mut digits = [0_u8; DIGITS];
        digits.copy_from_slice(self.to_string().as_bytes());
        digits
    }
}

impl fmt::Display for RoomPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:06}", self.0)
    }
}

/// Never printed: a log line or a panic message carrying this would hand over
/// the room.
impl fmt::Debug for RoomPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RoomPassword(<redacted>)")
    }
}

impl FromStr for RoomPassword {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        if value.len() != DIGITS || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            bail!("room password must contain six digits");
        }
        Self::from_u32(value.parse()?)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Invite {
    code: String,
    password: RoomPassword,
}

impl Invite {
    pub fn generate(code: String) -> Result<Self> {
        Self::from_parts(code, RoomPassword::random())
    }

    pub fn from_parts(code: String, password: RoomPassword) -> Result<Self> {
        validate_room_code(&code)?;
        Ok(Self { code, password })
    }

    pub fn code(&self) -> &str {
        &self.code
    }

    pub fn password(&self) -> RoomPassword {
        self.password
    }

    /// The form a player reads out: two groups of six digits.
    pub fn spoken(&self) -> String {
        format!("{} {}", self.code, self.password)
    }
}

impl fmt::Debug for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invite")
            .field("code", &self.code)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{INVITE_SCHEME}{}/{}", self.code, self.password)
    }
}

impl FromStr for Invite {
    type Err = anyhow::Error;

    /// Accepts every shape the same twelve digits can arrive in: a link, the
    /// two groups as spoken, or one run of digits. Someone reading numbers to
    /// a friend should not have to care which.
    fn from_str(value: &str) -> Result<Self> {
        let value = value.trim();
        let body = value.strip_prefix(INVITE_SCHEME).unwrap_or(value);
        let digits: String = body
            .chars()
            .filter(|character| !matches!(character, ' ' | '-' | '/' | '\t'))
            .collect();
        if digits.len() != DIGITS * 2 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            bail!(
                "an invitation is twelve digits, as a link like pearl://483920/517304 or as \"483920 517304\""
            );
        }
        let (code, password) = digits.split_at(DIGITS);
        Self::from_parts(code.to_owned(), password.parse()?)
    }
}

pub fn validate_room_code(code: &str) -> Result<()> {
    if code.len() == DIGITS && code.bytes().all(|byte| byte.is_ascii_digit()) {
        Ok(())
    } else {
        bail!("room code must contain six digits")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_invitation_round_trips_through_its_link() {
        let invite = Invite::from_parts(
            "483920".to_owned(),
            RoomPassword::from_u32(517_304).unwrap(),
        )
        .unwrap();
        assert_eq!(invite.to_string(), "pearl://483920/517304");
        assert_eq!(invite.spoken(), "483920 517304");
        assert_eq!(invite.to_string().parse::<Invite>().unwrap(), invite);
    }

    /// A player reading twelve digits to a friend should not have to explain
    /// where the spaces go.
    #[test]
    fn accepts_the_ways_a_person_would_actually_type_it() {
        let expected = Invite::from_parts(
            "483920".to_owned(),
            RoomPassword::from_u32(517_304).unwrap(),
        )
        .unwrap();
        for spelling in [
            "pearl://483920/517304",
            "483920 517304",
            "483920-517304",
            "483920517304",
            "  483920 517304  ",
        ] {
            assert_eq!(
                spelling.parse::<Invite>().unwrap(),
                expected,
                "{spelling} should be the same invitation",
            );
        }
    }

    #[test]
    fn rejects_anything_that_is_not_twelve_digits() {
        for spelling in [
            "483920",
            "48392051730",
            "4839205173045",
            "483920 51730a",
            "",
        ] {
            assert!(
                spelling.parse::<Invite>().is_err(),
                "{spelling} is not an invitation",
            );
        }
    }

    /// Leading zeros are part of the password, so the digits a host reads out
    /// have to be the digits a guest types.
    #[test]
    fn a_password_keeps_its_leading_zeros() {
        let password = RoomPassword::from_u32(1_234).unwrap();
        assert_eq!(password.to_string(), "001234");
        assert_eq!(&password.as_bytes(), b"001234");
        assert_eq!("001234".parse::<RoomPassword>().unwrap(), password);
    }

    #[test]
    fn a_password_never_prints_itself_by_accident() {
        let password = RoomPassword::from_u32(517_304).unwrap();
        assert_eq!(format!("{password:?}"), "RoomPassword(<redacted>)");
        let invite = Invite::from_parts("483920".to_owned(), password).unwrap();
        assert!(!format!("{invite:?}").contains("517304"));
    }

    #[test]
    fn random_passwords_stay_inside_the_six_digit_range() {
        for _ in 0..1_000 {
            let password = RoomPassword::random();
            assert_eq!(password.to_string().len(), 6);
            assert!(password.0 < PASSWORD_SPACE);
        }
        assert!(RoomPassword::from_u32(1_000_000).is_err());
    }
}
