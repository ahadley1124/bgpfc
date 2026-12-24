//! Keyed SHA1 and Meticulous Keyed SHA1 authentication (RFC 5880 §4.4,
//! §6.7.4), the two an implementation with authentication "MUST support"
//! (§6.7). A simple password goes in the clear and MD5 "is strongly
//! discouraged" (§4.3), so neither is here.

use std::fmt;
use std::num::NonZeroU8;

use crate::packet::{HEADER, Packet};
use crate::sha1::sha1;

/// Auth Len of both types.
const SECTION: u8 = 28;
const KEYED: u8 = 4;
const METICULOUS: u8 = 5;
/// Where the key or hash is in the packet.
const HASH_AT: usize = HEADER + 8;

/// A key, "a binary string of up to 20 bytes" (§6.7.4). It is not shown.
#[derive(Clone, PartialEq, Eq)]
pub struct Key([u8; 20]);

impl Key {
    /// `None` unless `key` has 1 to 20 octets.
    #[must_use]
    pub fn new(key: &[u8]) -> Option<Key> {
        if key.is_empty() {
            return None;
        }
        // §6.7.4: "padding with trailing zero bytes as necessary".
        let mut padded = [0; 20];
        padded.get_mut(..key.len())?.copy_from_slice(key);
        Some(Key(padded))
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(..)")
    }
}

/// How the packets of a session are authenticated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Auth {
    /// Auth Key ID.
    pub key_id: u8,
    /// The key.
    pub key: Key,
    /// Meticulous Keyed SHA1: the Sequence Number is another in every
    /// packet, so that none can be replayed.
    pub meticulous: bool,
}

impl Auth {
    fn kind(&self) -> u8 {
        if self.meticulous { METICULOUS } else { KEYED }
    }

    /// The octets of `packet` with an Authentication Section numbered
    /// `sequence`.
    pub(crate) fn sign(&self, packet: &Packet, sequence: u32) -> Vec<u8> {
        let mut out = packet.header(SECTION);
        out.extend_from_slice(&[self.kind(), SECTION, self.key_id, 0]);
        out.extend_from_slice(&sequence.to_be_bytes());
        let hash = {
            let mut keyed = out.clone();
            keyed.extend_from_slice(&self.key.0);
            sha1(&keyed)
        };
        out.extend_from_slice(&hash);
        out
    }

    /// The Sequence Number of the packet in `octets`, whose Authentication
    /// Section is `section`; `None` if the packet is not signed with our
    /// key.
    pub(crate) fn verify(&self, octets: &[u8], section: &[u8]) -> Option<u32> {
        // The Reserved octet is "ignored on receipt".
        let [kind, SECTION, id, _, s0, s1, s2, s3, hash @ ..] = section else {
            return None;
        };
        if *kind != self.kind() || *id != self.key_id {
            return None;
        }
        let mut keyed = octets.get(..HASH_AT)?.to_vec();
        keyed.extend_from_slice(&self.key.0);
        let good = sha1(&keyed);
        // In a time that does not tell how much of a forged hash is right.
        let equal =
            hash.len() == good.len() && hash.iter().zip(good).fold(0, |d, (a, b)| d | (a ^ b)) == 0;
        equal.then(|| u32::from_be_bytes([*s0, *s1, *s2, *s3]))
    }

    /// Whether a packet numbered `sequence` may follow the one numbered
    /// `last`: §6.7.4, up to three times Detect Mult ahead "when treated as
    /// an unsigned 32-bit circular number space", and the same one again
    /// only for Keyed SHA1.
    pub(crate) fn follows(&self, last: u32, sequence: u32, multiplier: NonZeroU8) -> bool {
        let ahead = sequence.wrapping_sub(last);
        ahead <= 3 * u32::from(multiplier.get()) && (ahead > 0 || !self.meticulous)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::tests::packet;
    use proptest::prelude::*;

    fn auth(meticulous: bool) -> Auth {
        Auth {
            key_id: 7,
            key: Key::new(b"secret").unwrap(),
            meticulous,
        }
    }

    #[test]
    fn a_key_has_one_to_twenty_octets_and_is_not_shown() {
        assert_eq!(Key::new(b""), None);
        assert_eq!(Key::new(&[1; 21]), None);
        assert!(Key::new(&[1; 20]).is_some());
        assert_eq!(format!("{:?}", auth(true).key), "Key(..)");
    }

    /// §4.4's layout, and the hash of the packet with the padded key in the
    /// place of the hash, worked out with Python's `hashlib`.
    #[test]
    fn the_section_is_laid_out_as_in_the_figure() {
        let p = Packet::decode(&[
            0x20, 0x40, 3, 24, 0, 0, 0, 1, 0, 0, 0, 0, 0, 15, 66, 64, 0, 4, 147, 224, 0, 0, 0, 0,
        ])
        .unwrap()
        .0;
        let b = auth(true).sign(&p, 0x0102_0304);
        assert_eq!(b.len(), 52);
        assert_eq!((b[1], b[3]), (0x44, 52));
        assert_eq!(b[24..32], [5, 28, 7, 0, 1, 2, 3, 4]);
        assert_eq!(
            crate::hex(&b[32..]),
            "5244fb4c4cb278703517bd224ddb61d8e797d8b4"
        );
        assert_eq!(auth(false).sign(&p, 1)[24], 4);
    }

    #[test]
    fn a_sequence_number_may_be_three_times_the_multiplier_ahead() {
        let three = NonZeroU8::new(3).unwrap();
        for (last, next, keyed, meticulous) in [
            (5, 5, true, false),
            (5, 6, true, true),
            (5, 14, true, true),
            (5, 15, false, false),
            (5, 4, false, false),
            (u32::MAX, 0, true, true),
            (u32::MAX - 1, 7, true, true),
            (u32::MAX - 1, 8, false, false),
        ] {
            assert_eq!(auth(false).follows(last, next, three), keyed);
            assert_eq!(auth(true).follows(last, next, three), meticulous);
        }
    }

    proptest! {
        #![proptest_config(crate::proptest_config(256))]

        #[test]
        fn only_what_was_signed_with_the_key_verifies(
            p in packet(), sequence: u32, meticulous: bool, at in 0usize..52, bit in 0u32..8,
        ) {
            let a = auth(meticulous);
            let verify = |a: &Auth, b: &[u8]| {
                let (_, section) = Packet::decode(b).ok()?;
                a.verify(b, section?)
            };
            let mut b = a.sign(&p, sequence);
            prop_assert_eq!(verify(&a, &b), Some(sequence));
            let other = Auth { key: Key::new(b"Secret").unwrap(), ..a.clone() };
            prop_assert_eq!(verify(&other, &b), None);
            let other = Auth { key_id: 8, ..a.clone() };
            prop_assert_eq!(verify(&other, &b), None);
            let other = Auth { meticulous: !meticulous, ..a.clone() };
            prop_assert_eq!(verify(&other, &b), None);
            b[at] ^= 1 << bit;
            prop_assert_eq!(verify(&a, &b), None);
        }
    }
}
