//! The secrets that packets are signed with.
//!
//! Implements: RFC 5709 §3.3, RFC 5310 §3.3 (how a secret becomes a key, and what fills
//! the place of the digest).

use bgpfc_crypto::Hash;

/// A shared secret.
#[derive(Clone, PartialEq, Eq)]
pub struct Key {
    /// Its number, of which OSPF version 2 has eight bits, and HMAC-MD5 in IS-IS none.
    pub id: u16,
    /// What makes the digests.
    pub hash: Hash,
    /// The secret.
    pub secret: Vec<u8>,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "key {} {:?}", self.id, self.hash)
    }
}

/// Why a packet is not who it says it is from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Refused {
    /// Its authentication is of another type than the link's.
    Type,
    /// Its key is none of the link's.
    Key,
    /// Its password or digest is wrong.
    Digest,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Refused::Type => "authentication type mismatch",
            Refused::Key => "unknown key",
            Refused::Digest => "authentication failed",
        })
    }
}

/// "the hexadecimal value 0x878FE1F3 repeated" (RFC 5709 §3.3).
const PAD: [u8; 4] = [0x87, 0x8f, 0xe1, 0xf3];
/// Octets to have in the place of `len` of a digest while it is worked out.
#[must_use]
pub fn pad(len: usize) -> Vec<u8> {
    PAD.repeat(len / PAD.len())
}

impl Key {
    /// The secret and `more`, hashed if longer than a digest (RFC 5709 §3.3 (1)).
    #[must_use]
    pub fn sized(&self, more: &[u8]) -> Vec<u8> {
        let key = [&self.secret, more].concat();
        if key.len() > self.hash.len() {
            self.hash.digest(&[&key]).as_bytes().to_vec()
        } else {
            key
        }
    }
}
