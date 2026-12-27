//! Who may take part: the authentication of packets of version 2. `RIPng` has none of its own
//! (RFC 2080 §4 leaves it to IPv6).
//!
//! Implements: RFC 2453 §4.1 (passwords); RFC 2082 and RFC 4822 (digests).

use std::fmt;
use std::ops::Range;

use bgpfc_crypto::{Digest, Hash, Mac};

use crate::packet::{AF_AUTH, ENTRY};

/// `Authentication Type` of a password (RFC 2453 §4.1).
const PASSWORD: u16 = 2;
/// And of a digest (RFC 4822 §2).
const DIGEST: u16 = 3;
/// Octets of a password.
const PASSWORD_LEN: usize = 16;
/// Octets before the digest at the end of a packet: 0xffff and 1 (RFC 4822 §2).
const TAIL: usize = 4;
/// "the hexadecimal value 0x878FE1F3 repeated (L/4) times" (RFC 4822 §3.3).
const PAD: [u8; 4] = [0x87, 0x8f, 0xe1, 0xf3];

/// How the packets of a link are authenticated.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Auth {
    /// They are not.
    #[default]
    None,
    /// By a password that all can read.
    Password(Vec<Secret>),
    /// By digests.
    Digest(Vec<Secret>),
}

/// How a digest is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// The secret comes after the packet (RFC 2082 §3.2.1, RFC 4822 §3.2).
    Keyed(Hash),
    /// HMAC (RFC 4822 §3.3).
    Hmac(Hash),
    /// A code that takes the secret by itself, one of those of BLAKE2 (RFC 7693 §2.9).
    ///
    /// NOTE(interop): no RFC has them for RIP. As with BIRD, the secret comes after the packet as
    /// well, as it does with [`How::Keyed`].
    Code(Mac),
}

/// A password, and when it is to be used, in seconds since 1970.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret {
    /// Its number; a password without a digest has none in packets.
    pub id: u8,
    /// How digests are made.
    pub how: How,
    /// The password.
    pub octets: Vec<u8>,
    /// While it signs.
    pub signs: Range<u64>,
    /// While what it has signed is taken.
    pub accepted: Range<u64>,
}

impl fmt::Debug for Secret {
    /// Without the password.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "secret {} {:?}", self.id, self.how)
    }
}

/// Why a packet is not who it says it is from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Refused {
    /// Its authentication is of another type than ours, this one.
    Type(u16),
    /// The password is wrong.
    Password,
    /// We have no key with this number, or not now.
    Key(u8),
    /// The lengths that it says are not those that it has.
    Length,
    /// The digest is wrong.
    Digest,
    /// It was sent before one that we have already, by its number.
    Sequence,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refused::Type(n) => write!(f, "authentication method mismatch ({n})"),
            Refused::Password => f.write_str("wrong password"),
            Refused::Key(n) => write!(f, "no suitable password found ({n})"),
            Refused::Length => f.write_str("wrong authentication length"),
            Refused::Digest => f.write_str("wrong authentication code"),
            Refused::Sequence => f.write_str("lower sequence number"),
        }
    }
}

/// What a packet that is authentic has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Authentic {
    /// How long it is without the digest.
    pub len: usize,
    /// The number of the key, and that of the packet.
    pub sequence: Option<(u8, u32)>,
}

impl How {
    /// Octets of a digest.
    #[must_use]
    pub const fn len(self) -> usize {
        match self {
            How::Keyed(h) | How::Hmac(h) => h.len(),
            How::Code(m) => m.len(),
        }
    }

    /// Never.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        false
    }
}

/// `octets`, cut or filled up with zeros to `len`.
fn sized(octets: &[u8], len: usize) -> Vec<u8> {
    let mut out = octets.to_vec();
    out.resize(len, 0);
    out
}

/// Whether both are the same, in a time that does not tell how much of it is.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |all, (a, b)| all | (a ^ b)) == 0
}

impl Secret {
    /// The digest of `packet`, which ends with the four octets before it.
    fn digest(&self, packet: &[u8]) -> Digest {
        match self.how {
            // RFC 4822 §3.2.2: "the RIPv2 Authentication Key is appended", padded or cut.
            How::Keyed(h) => h.digest(&[packet, &sized(&self.octets, h.len())]),
            // RFC 4822 §3.3 (1): "If the Authentication Key is more than L octets long, then Ko
            // is set to H(Authentication Key)."
            How::Hmac(h) if self.octets.len() > h.len() => {
                self.hmac(h.digest(&[&self.octets]).as_bytes(), h, packet)
            }
            How::Hmac(h) => self.hmac(&self.octets, h, packet),
            How::Code(m) => m.of(&self.octets, &[packet, &sized(&self.octets, m.len())]),
        }
    }

    fn hmac(&self, key: &[u8], hash: Hash, packet: &[u8]) -> Digest {
        hash.hmac(key, &[packet, &PAD.repeat(self.how.len() / PAD.len())])
    }

    /// Whether `digest` is that of `packet`.
    fn made(&self, packet: &[u8], digest: &[u8]) -> bool {
        // NOTE(interop): BIRD hashes a key only if it is longer than a block of the hash, as RFC
        // 2104 has it, and not than a digest. What it signs so is taken; what we sign is as RFC
        // 4822 has it.
        let as_bird = || match self.how {
            How::Hmac(h) if self.octets.len() > h.len() => {
                self.hmac(&self.octets, h, packet).matches(digest)
            }
            _ => false,
        };
        self.digest(packet).matches(digest) || as_bird()
    }
}

/// The one of `all` that is to be used at `wall`: the last to begin of those whose time it is.
///
/// RFC 4822 §5.1: once the last one has expired it is used on, so that the network does not
/// fall apart; `false` says that this is so.
fn current(all: &[Secret], wall: u64) -> Option<(&Secret, bool)> {
    let now = all.iter().filter(|s| s.signs.contains(&wall));
    // Of those that begin together the first in the configuration.
    let last = now.rev().max_by_key(|s| s.signs.start);
    let expired = || {
        let gone = all.iter().filter(|s| s.signs.end <= wall);
        gone.max_by_key(|s| s.signs.end)
    };
    last.map(|s| (s, true))
        .or_else(|| expired().map(|s| (s, false)))
}

/// Those of `all` that are accepted at `wall`, or the last to expire if none is (RFC 4822 §5.1).
fn accepted(all: &[Secret], wall: u64) -> impl Iterator<Item = &Secret> {
    let any = all.iter().any(|s| s.accepted.contains(&wall));
    let gone = all.iter().filter(|s| s.accepted.end <= wall);
    let last = gone.map(|s| s.accepted.end).max();
    all.iter()
        .filter(move |s| s.accepted.contains(&wall) || !any && Some(s.accepted.end) == last)
}

impl Auth {
    /// Octets of the entry that it takes at the beginning of a packet.
    #[must_use]
    pub const fn head(&self) -> usize {
        match self {
            Auth::None => 0,
            _ => ENTRY,
        }
    }

    /// Octets that it may add at the end of one.
    #[must_use]
    pub fn tail(&self) -> usize {
        match self {
            Auth::Digest(all) => TAIL + all.iter().map(|s| s.how.len()).max().unwrap_or(0),
            _ => 0,
        }
    }

    /// Fill in the entry at `at` of `packet`, which has room for it, and append what else there
    /// is to it. The packet has the number `sequence`, and `wall` is the time. Whether a password
    /// was there for this time.
    pub fn sign(&self, packet: &mut Vec<u8>, at: usize, sequence: u32, wall: u64) -> bool {
        let (all, kind) = match self {
            Auth::None => return true,
            Auth::Password(all) => (all, PASSWORD),
            Auth::Digest(all) => (all, DIGEST),
        };
        let Some((secret, is_valid)) = current(all, wall) else {
            return false;
        };
        let mut entry = AF_AUTH.to_be_bytes().to_vec();
        entry.extend_from_slice(&kind.to_be_bytes());
        if kind == PASSWORD {
            entry.extend(sized(&secret.octets, PASSWORD_LEN));
        } else {
            // RFC 4822 §2: where the digest starts, the key, its length and the number.
            let len = u16::try_from(packet.len()).unwrap_or(u16::MAX);
            entry.extend_from_slice(&len.to_be_bytes());
            // NOTE(interop): RFC 4822 §3.2.1 has 16 for keyed MD5, and Cisco and BIRD 20, with
            // the four octets before it. Whoever checks takes both.
            let digest = match secret.how {
                How::Keyed(h) => h.len() + TAIL,
                How::Code(m) => m.len() + TAIL,
                How::Hmac(h) => h.len(),
            };
            entry.extend_from_slice(&[secret.id, u8::try_from(digest).unwrap_or(u8::MAX)]);
            entry.extend_from_slice(&sequence.to_be_bytes());
        }
        entry.resize(ENTRY, 0);
        if let Some(room) = packet.get_mut(at..at + ENTRY) {
            room.copy_from_slice(&entry);
        }
        if kind == DIGEST {
            packet.extend_from_slice(&[0xff, 0xff, 0, 1]);
            let digest = secret.digest(packet);
            packet.extend_from_slice(digest.as_bytes());
        }
        is_valid
    }

    /// Whether `packet`, whose entries start at `at`, is authentic at the time `wall`. Whether
    /// its number is a new one is for the caller, who knows the neighbor.
    ///
    /// # Errors
    /// Why it is not.
    pub fn verify(&self, packet: &[u8], at: usize, wall: u64) -> Result<Authentic, Refused> {
        let entry = packet.get(at..).and_then(<[u8]>::first_chunk::<ENTRY>);
        // RFC 2453 §4.1: "If the Address Family Identifier of the first [...] entry in the
        // message is 0xFFFF, then the remainder of the entry contains the authentication."
        let entry = entry.filter(|e| e[..2] == AF_AUTH.to_be_bytes());
        let kind = entry.map_or(0, |e| u16::from_be_bytes([e[2], e[3]]));
        let len = packet.len();
        match (self, kind, entry) {
            (Auth::None, 0, _) => Ok(Authentic {
                len,
                sequence: None,
            }),
            (Auth::Password(all), PASSWORD, Some(e)) => {
                let is_it = |s: &Secret| same(&sized(&s.octets, PASSWORD_LEN), &e[4..]);
                let found = accepted(all, wall).any(is_it);
                let sequence = None;
                found
                    .then_some(Authentic { len, sequence })
                    .ok_or(Refused::Password)
            }
            (Auth::Digest(all), DIGEST, Some(e)) => {
                let [_, _, _, _, l0, l1, id, digest_len, s0, s1, s2, s3, ..] = *e;
                let len = usize::from(u16::from_be_bytes([l0, l1]));
                let mut found = accepted(all, wall).filter(|s| s.id == id).peekable();
                found.peek().ok_or(Refused::Key(id))?;
                if len < at + ENTRY || !(len - at).is_multiple_of(ENTRY) {
                    return Err(Refused::Length);
                }
                let (body, digest) = packet.split_at_checked(len + TAIL).ok_or(Refused::Length)?;
                if body[len..] != [0xff, 0xff, 0, 1] {
                    return Err(Refused::Length);
                }
                let said = usize::from(digest_len);
                let fits = |s: &&Secret| said == s.how.len() || said == s.how.len() + TAIL;
                let mut found = found.filter(fits).peekable();
                found.peek().ok_or(Refused::Length)?;
                found
                    .any(|s| s.made(body, digest))
                    .then_some(Authentic {
                        len,
                        sequence: Some((id, u32::from_be_bytes([s0, s1, s2, s3]))),
                    })
                    .ok_or(Refused::Digest)
            }
            _ => Err(Refused::Type(kind)),
        }
    }
}
