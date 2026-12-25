//! Who may take part on a link: the authentication of packets.
//!
//! Implements: RFC 2328 §D (null, simple password, MD5); RFC 5709 §3 (HMAC-SHA);
//! RFC 7166 §4 (the Authentication Trailer of version 3).

use std::net::IpAddr;

use bgpfc_crypto::{Digest, Hash};
use bgpfc_igp::pad as pad_octets;
pub use bgpfc_igp::{Key, Refused};

use crate::Version;
use crate::packet::{Frame, Options};

/// How the packets of a link are authenticated.
#[derive(Clone, Default, PartialEq, Eq)]
pub enum Auth {
    /// They are not.
    #[default]
    None,
    /// By eight octets that all can read. Version 2.
    Password([u8; 8]),
    /// By digests. The first key signs, and all of them are taken.
    Keys(Vec<Key>),
}

impl std::fmt::Debug for Auth {
    /// Without the secrets.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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
    if key.hash == Hash::Md5 {
        // §D.4.3: "the 16 byte MD5 key is appended", cut or padded.
        let mut secret = [0; 16];
        for (to, from) in secret.iter_mut().zip(&key.secret) {
            *to = *from;
        }
        return key.hash.digest(&[packet, &secret]);
    }
    let pad = pad_octets(key.hash.len());
    key.hash.hmac(&key.sized(&[]), &[packet, &pad])
}

/// The digest of a packet of version 3 from `source` with the first octets of
/// its trailer.
fn digest_v3(key: &Key, source: IpAddr, packet: &[u8], trailer: &[u8]) -> Digest {
    // §4.5: "the first 16 octets contain the IPv6 source address".
    let mut pad = match source {
        IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
        IpAddr::V6(a) => a.octets(),
    }
    .to_vec();
    pad.extend(pad_octets(key.hash.len() - 16));
    let parts = [packet, trailer, &pad];
    key.hash.hmac(&key.sized(&PROTOCOL), &parts)
}

impl Auth {
    /// Octets that it adds to a packet, for the room that is left.
    #[must_use]
    pub fn len(&self, version: Version) -> usize {
        match self {
            Auth::Keys(keys) => keys.first().map_or(0, |k| {
                k.hash.len() + if version == Version::V3 { TRAILER } else { 0 }
            }),
            _ => 0,
        }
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
    /// `sequence`, needs, and its checksum.
    pub fn sign(&self, version: Version, packet: &mut Vec<u8>, source: IpAddr, sequence: u64) {
        let key = match self {
            Auth::Keys(keys) => keys.first(),
            _ => None,
        };
        match (version, key) {
            (Version::V2, Some(key)) => {
                // §D.4.3: the checksum is not computed.
                let len = u8::try_from(key.hash.len()).unwrap_or(0);
                packet[14..16].copy_from_slice(&[0, 2]);
                packet[16..20].copy_from_slice(&[0, 0, key.id.to_be_bytes()[1], len]);
                packet[20..24].copy_from_slice(&sequence.to_be_bytes()[4..]);
                let digest = digest_v2(key, packet);
                packet.extend_from_slice(digest.as_bytes());
            }
            (Version::V2, None) => {
                let sum = crate::packet::ip_checksum(&[&packet[..16], &packet[24..]]);
                packet[12..14].copy_from_slice(&sum.to_be_bytes());
                if let Auth::Password(password) = self {
                    // The type is under the checksum.
                    packet[14..16].copy_from_slice(&[0, 1]);
                    packet[12..14].copy_from_slice(&[0, 0]);
                    let sum = crate::packet::ip_checksum(&[&packet[..16], &packet[24..]]);
                    packet[12..14].copy_from_slice(&sum.to_be_bytes());
                    packet[16..24].copy_from_slice(password);
                }
            }
            (Version::V3, Some(key)) => {
                let len = u16::try_from(TRAILER + key.hash.len()).unwrap_or(0);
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
    /// neighbor.
    ///
    /// # Errors
    /// Why it is not.
    pub fn verify(&self, frame: &Frame<'_>, source: IpAddr) -> Result<Option<u64>, Refused> {
        match frame.header.version {
            Version::V2 => self.verify_v2(frame),
            Version::V3 => self.verify_v3(frame, source),
        }
    }

    fn verify_v2(&self, frame: &Frame<'_>) -> Result<Option<u64>, Refused> {
        let (kind, data) = frame.auth;
        match (self, kind) {
            (Auth::None, 0) => Ok(None),
            (Auth::Password(ours), 1) if *ours == data => Ok(None),
            (Auth::Password(_), 1) => Err(Refused::Digest),
            (Auth::Keys(keys), 2) => {
                let [_, _, id, len, sequence @ ..] = data;
                let id = u16::from(id);
                let mut found = keys.iter().filter(|k| k.id == id).peekable();
                found.peek().ok_or(Refused::Key)?;
                let digest = (frame.trailer.get(..usize::from(len))).ok_or(Refused::Digest)?;
                found
                    .any(|k| digest_v2(k, frame.packet).matches(digest))
                    .then(|| Some(u32::from_be_bytes(sequence).into()))
                    .ok_or(Refused::Digest)
            }
            _ => Err(Refused::Type),
        }
    }

    fn verify_v3(&self, frame: &Frame<'_>, source: IpAddr) -> Result<Option<u64>, Refused> {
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
        let mut found = keys.iter().filter(|k| k.id == id).peekable();
        found.peek().ok_or(Refused::Key)?;
        let sequence = sequence.first_chunk::<8>().ok_or(Refused::Type)?;
        let digest = trailer.get(TRAILER..len).ok_or(Refused::Digest)?;
        let head = &trailer[..TRAILER];
        found
            .any(|k| digest_v3(k, source, packet, head).matches(digest))
            .then(|| Some(u64::from_be_bytes(*sequence)))
            .ok_or(Refused::Digest)
    }
}
