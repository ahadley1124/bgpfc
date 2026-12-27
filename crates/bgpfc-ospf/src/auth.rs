//! Who may take part on a link: the authentication of packets.
//!
//! Implements: RFC 2328 §D (null, simple password, MD5, and the lifetimes of keys); RFC 5709 §3 (HMAC-SHA);
//! RFC 7166 §4 (the Authentication Trailer of version 3).

use std::fmt;
use std::net::IpAddr;
use std::ops::Range;

use bgpfc_crypto::{Digest, Hash};
pub use bgpfc_igp::Refused;
use bgpfc_igp::pad as pad_octets;

use crate::Version;
use crate::packet::{Frame, Options};

/// How the packets of a link are authenticated.
#[derive(Clone, Default, PartialEq, Eq)]
pub enum Auth {
    /// They are not.
    #[default]
    None,
    /// By eight octets that all can read. Version 2.
    Password(Vec<Key>),
    /// By digests.
    Keys(Vec<Key>),
}

/// How a digest is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// The secret comes after the packet: with MD5 as RFC 2328 §D.4.3 has it, and likewise with
    /// others in BIRD. Version 2.
    Keyed(Hash),
    /// HMAC (RFC 5709 §3.3, RFC 7166 §4.5).
    Hmac(Hash),
}

impl How {
    const fn hash(self) -> Hash {
        match self {
            How::Keyed(h) | How::Hmac(h) => h,
        }
    }
}

/// A shared secret, and when it is to be used, in seconds since 1970.
#[derive(Clone, PartialEq, Eq)]
pub struct Key {
    /// Its number, of which version 2 has eight bits; a password without a digest has none in
    /// packets.
    pub id: u16,
    /// What makes the digests.
    pub how: How,
    /// The secret.
    pub secret: Vec<u8>,
    /// While it signs.
    pub signs: Range<u64>,
    /// While what it has signed is taken.
    pub accepted: Range<u64>,
}

impl Key {
    /// For always.
    pub const EVER: Range<u64> = 0..u64::MAX;

    /// `packet` and what else there is under HMAC with the secret and `more`, which are hashed if
    /// longer than a digest (RFC 5709 §3.3 (1), RFC 7166 §4.5 (1)).
    fn hmac(&self, hash: Hash, more: &[u8], parts: &[&[u8]]) -> Digest {
        let key = [&self.secret, more].concat();
        if key.len() > hash.len() {
            hash.hmac(hash.digest(&[&key]).as_bytes(), parts)
        } else {
            hash.hmac(&key, parts)
        }
    }

    /// The eight octets that a password has in a packet.
    fn password(&self) -> [u8; 8] {
        let mut out = [0; 8];
        for (to, from) in out.iter_mut().zip(&self.secret) {
            *to = *from;
        }
        out
    }
}

impl fmt::Debug for Key {
    /// Without the secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "key {} {:?}", self.id, self.how)
    }
}

/// The one of `all` that signs at `wall`: the last to begin of those whose time it is.
///
/// RFC 2328 §D.3: "In the event that the last key associated with an interface expires [...]
/// treat the key as having an infinite lifetime".
fn current(all: &[Key], wall: u64) -> Option<&Key> {
    let now = all.iter().filter(|k| k.signs.contains(&wall));
    // Of those that begin together the first in the configuration.
    let last = now.rev().max_by_key(|k| k.signs.start);
    let expired = || {
        let gone = all.iter().filter(|k| k.signs.end <= wall);
        gone.max_by_key(|k| k.signs.end)
    };
    last.or_else(expired)
}

/// Those of `all` that are taken at `wall`, or the last to expire if none is.
fn accepted(all: &[Key], wall: u64) -> impl Iterator<Item = &Key> {
    let any = all.iter().any(|k| k.accepted.contains(&wall));
    let gone = all.iter().filter(|k| k.accepted.end <= wall);
    let last = gone.map(|k| k.accepted.end).max();
    all.iter()
        .filter(move |k| k.accepted.contains(&wall) || !any && Some(k.accepted.end) == last)
}

impl fmt::Debug for Auth {
    /// Without the secrets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Auth::None => f.write_str("none"),
            Auth::Password(_) => f.write_str("password"),
            Auth::Keys(keys) => f.debug_list().entries(keys.iter().map(|k| k.id)).finish(),
        }
    }
}

/// The Cryptographic Protocol ID of version 3 (RFC 7166 §4.4, §7).
const PROTOCOL: [u8; 2] = [0, 1];
/// Octets of an Authentication Trailer before the digest.
const TRAILER: usize = 16;

/// The digest of a packet of version 2, with its key ID and sequence number
/// filled in.
fn digest_v2(key: &Key, packet: &[u8]) -> Digest {
    match key.how {
        How::Keyed(hash) => {
            // §D.4.3: "the 16 byte MD5 key is appended", cut or padded.
            let mut secret = key.secret.clone();
            secret.resize(hash.len(), 0);
            hash.digest(&[packet, &secret])
        }
        How::Hmac(hash) => key.hmac(hash, &[], &[packet, &pad_octets(hash.len())]),
    }
}

/// What fills the place of the digest in version 3.
fn pad_v3(hash: Hash, source: IpAddr) -> Vec<u8> {
    // §4.5: "the first 16 octets contain the IPv6 source address".
    let mut pad = match source {
        IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
        IpAddr::V6(a) => a.octets(),
    }
    .to_vec();
    pad.extend(pad_octets(hash.len() - pad.len()));
    pad
}

/// The digest of a packet of version 3 from `source` with the first octets of
/// its trailer.
fn digest_v3(key: &Key, source: IpAddr, packet: &[u8], trailer: &[u8]) -> Digest {
    let hash = key.how.hash();
    let pad = pad_v3(hash, source);
    key.hmac(hash, &PROTOCOL, &[packet, trailer, &pad])
}

/// Whether `digest` is that of `parts` with `key` as BIRD makes it.
// NOTE(interop): BIRD hashes the key of an HMAC only if it is longer than a block of the hash, as
// RFC 2104 has it, and not than a digest. What it signs so is taken; what we sign is as the RFCs
// have it.
fn is_birds(key: &Key, more: &[u8], parts: &[&[u8]], digest: &[u8]) -> bool {
    let How::Hmac(hash) = key.how else {
        return false;
    };
    let whole = [&key.secret, more].concat();
    whole.len() > hash.len() && hash.hmac(&whole, parts).matches(digest)
}

impl Auth {
    /// Octets that it may add to a packet, for the room that is left.
    #[must_use]
    pub fn len(&self, version: Version) -> usize {
        match self {
            Auth::Keys(keys) => {
                let longest = keys.iter().map(|k| k.how.hash().len()).max();
                longest.map_or(0, |len| {
                    len + if version == Version::V3 { TRAILER } else { 0 }
                })
            }
            _ => 0,
        }
    }

    /// The keys whose time to sign ended after `before` and by `wall`, each with whether it is
    /// used on, as there is no other (RFC 2328 §D.3).
    pub(crate) fn expired(&self, before: u64, wall: u64) -> impl Iterator<Item = (u16, bool)> {
        let all: &[Key] = match self {
            Auth::None => &[],
            Auth::Password(all) | Auth::Keys(all) => all,
        };
        let is_last = !all.iter().any(|k| k.signs.end > wall);
        let over = all
            .iter()
            .filter(move |k| (before + 1..=wall).contains(&k.signs.end));
        over.map(move |k| (k.id, is_last))
    }

    /// Whether it adds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        matches!(self, Auth::None | Auth::Password(_))
    }

    /// What it adds to the options of version 3.
    #[must_use]
    pub fn options(&self, version: Version) -> Options {
        Options::default().with_if(version == Version::V3 && !self.is_empty(), Options::TRAILER)
    }

    /// Fill in and append what `packet`, sent from `source` with the number
    /// `sequence`, needs, and its checksum. `wall` is the time.
    pub fn sign(
        &self,
        version: Version,
        packet: &mut Vec<u8>,
        (source, sequence): (IpAddr, u64),
        wall: u64,
    ) {
        let key = match self {
            Auth::Keys(keys) => current(keys, wall),
            _ => None,
        };
        match (version, key) {
            (Version::V2, Some(key)) => {
                // §D.4.3: the checksum is not computed.
                let len = u8::try_from(key.how.hash().len()).unwrap_or(0);
                packet[14..16].copy_from_slice(&[0, 2]);
                packet[16..20].copy_from_slice(&[0, 0, key.id.to_be_bytes()[1], len]);
                packet[20..24].copy_from_slice(&sequence.to_be_bytes()[4..]);
                let digest = digest_v2(key, packet);
                packet.extend_from_slice(digest.as_bytes());
            }
            (Version::V2, None) => {
                let sum = crate::packet::ip_checksum(&[&packet[..16], &packet[24..]]);
                packet[12..14].copy_from_slice(&sum.to_be_bytes());
                if let Auth::Password(all) = self {
                    let password = current(all, wall).map_or([0; 8], Key::password);
                    // The type is under the checksum.
                    packet[14..16].copy_from_slice(&[0, 1]);
                    packet[12..14].copy_from_slice(&[0, 0]);
                    let sum = crate::packet::ip_checksum(&[&packet[..16], &packet[24..]]);
                    packet[12..14].copy_from_slice(&sum.to_be_bytes());
                    packet[16..24].copy_from_slice(&password);
                }
            }
            (Version::V3, Some(key)) => {
                let len = u16::try_from(TRAILER + key.how.hash().len()).unwrap_or(0);
                let mut trailer = [0, 1].to_vec();
                trailer.extend_from_slice(&len.to_be_bytes());
                trailer.extend_from_slice(&[0, 0]);
                trailer.extend_from_slice(&key.id.to_be_bytes());
                trailer.extend_from_slice(&sequence.to_be_bytes());
                let digest = digest_v3(key, source, packet, &trailer);
                packet.extend_from_slice(&trailer);
                packet.extend_from_slice(digest.as_bytes());
            }
            // The kernel fills in the checksum (RFC 5340 §A.3.1).
            (Version::V3, None) => {}
        }
    }

    /// Whether `frame` from `source` is authentic, and its sequence number where
    /// it has one. Whether that is a new one is for the caller, who knows the
    /// neighbor. `wall` is the time.
    ///
    /// # Errors
    /// Why it is not.
    pub fn verify(
        &self,
        frame: &Frame<'_>,
        source: IpAddr,
        wall: u64,
    ) -> Result<Option<u64>, Refused> {
        match frame.header.version {
            Version::V2 => self.verify_v2(frame, wall),
            Version::V3 => self.verify_v3(frame, source, wall),
        }
    }

    fn verify_v2(&self, frame: &Frame<'_>, wall: u64) -> Result<Option<u64>, Refused> {
        let (kind, data) = frame.auth;
        match (self, kind) {
            (Auth::None, 0) => Ok(None),
            (Auth::Password(all), 1) => {
                let mut taken = accepted(all, wall);
                let is_ours = taken.any(|k| k.password() == data);
                is_ours.then_some(None).ok_or(Refused::Digest)
            }
            (Auth::Keys(keys), 2) => {
                let [_, _, id, len, sequence @ ..] = data;
                let id = u16::from(id);
                let mut found = accepted(keys, wall).filter(|k| k.id == id).peekable();
                found.peek().ok_or(Refused::Key)?;
                let digest = (frame.trailer.get(..usize::from(len))).ok_or(Refused::Digest)?;
                let is_right = |k: &Key| {
                    let parts = [frame.packet, &pad_octets(k.how.hash().len())];
                    digest_v2(k, frame.packet).matches(digest) || is_birds(k, &[], &parts, digest)
                };
                found
                    .any(is_right)
                    .then(|| Some(u32::from_be_bytes(sequence).into()))
                    .ok_or(Refused::Digest)
            }
            _ => Err(Refused::Type),
        }
    }

    fn verify_v3(
        &self,
        frame: &Frame<'_>,
        source: IpAddr,
        wall: u64,
    ) -> Result<Option<u64>, Refused> {
        let Auth::Keys(keys) = self else {
            // RFC 7166 §4.6: the trailer is looked at where it is configured.
            return Ok(None);
        };
        // §2.2: what is signalled between the two is signed with the packet.
        let (packet, trailer) = frame.with_signalling();
        let [0, 1, l0, l1, _, _, i0, i1, sequence @ ..] = trailer else {
            return Err(Refused::Type);
        };
        let len = usize::from(u16::from_be_bytes([*l0, *l1]));
        let id = u16::from_be_bytes([*i0, *i1]);
        let mut found = accepted(keys, wall).filter(|k| k.id == id).peekable();
        found.peek().ok_or(Refused::Key)?;
        let sequence = sequence.first_chunk::<8>().ok_or(Refused::Type)?;
        let digest = trailer.get(TRAILER..len).ok_or(Refused::Digest)?;
        let head = &trailer[..TRAILER];
        let is_right = |k: &Key| {
            let parts = [packet, head, &pad_v3(k.how.hash(), source)];
            digest_v3(k, source, packet, head).matches(digest)
                || is_birds(k, &PROTOCOL, &parts, digest)
        };
        found
            .any(is_right)
            .then(|| Some(u64::from_be_bytes(*sequence)))
            .ok_or(Refused::Digest)
    }
}
