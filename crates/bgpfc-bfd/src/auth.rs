//! Authentication of packets (RFC 5880 §4.2 to §4.4, §6.7): Keyed SHA1 and Meticulous Keyed SHA1,
//! the two an implementation with authentication "MUST support" (§6.7), and what is there for
//! neighbors that have nothing better: Keyed MD5 and Meticulous Keyed MD5, which are "strongly
//! discouraged" (§4.3), and a simple password, which goes in the clear.

use std::fmt;
use std::num::NonZeroU8;
use std::ops::Range;

use crate::packet::{HEADER, Packet};
use bgpfc_crypto::Hash;

/// Where the key or the digest of a section with one is in the packet.
const DIGEST_AT: usize = HEADER + 8;

/// How packets are authenticated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// With the password itself (§6.7.2).
    Simple,
    /// With an MD5 digest (§6.7.3).
    Md5,
    /// With a SHA1 digest (§6.7.4).
    Sha1,
}

impl Method {
    /// The octets of the longest key.
    #[must_use]
    pub const fn longest_key(self) -> usize {
        match self {
            Method::Simple | Method::Md5 => 16,
            Method::Sha1 => 20,
        }
    }

    fn hash(self) -> Option<Hash> {
        match self {
            Method::Simple => None,
            Method::Md5 => Some(Hash::Md5),
            Method::Sha1 => Some(Hash::Sha1),
        }
    }
}

/// A key, and when it is used. The key itself is not shown.
#[derive(Clone, PartialEq, Eq)]
pub struct Key {
    /// Auth Key ID.
    pub id: u8,
    octets: Vec<u8>,
    /// While it signs, in seconds since 1970.
    pub signs: Range<u64>,
    /// While what it has signed is taken.
    pub accepted: Range<u64>,
}

/// Always, for a [`Key`].
pub const EVER: Range<u64> = 0..u64::MAX;

impl Key {
    /// One that is always used; `None` unless `key` has 1 octet to as many as `method` takes.
    #[must_use]
    pub fn new(method: Method, id: u8, key: &[u8]) -> Option<Key> {
        if key.is_empty() || key.len() > method.longest_key() {
            return None;
        }
        let mut octets = key.to_vec();
        if method != Method::Simple {
            // §6.7.3, §6.7.4: "padded with trailing zero bytes as necessary".
            octets.resize(method.longest_key(), 0);
        }
        Some(Key {
            id,
            octets,
            signs: EVER,
            accepted: EVER,
        })
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key({})", self.id)
    }
}

/// How the packets of a session are authenticated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Auth {
    /// With what.
    pub method: Method,
    /// Meticulous: the Sequence Number is another in every packet, so that none can be replayed.
    /// It is nothing for a simple password.
    pub meticulous: bool,
    /// The keys, made for `method`.
    pub keys: Vec<Key>,
}

/// The Sequence Number of a packet that is signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Numbered {
    /// It has none, with a password.
    No,
    /// It has this one.
    By(u32),
}

impl Auth {
    fn kind(&self) -> u8 {
        match (self.method, self.meticulous) {
            (Method::Simple, _) => 1,
            (Method::Md5, false) => 2,
            (Method::Md5, true) => 3,
            (Method::Sha1, false) => 4,
            (Method::Sha1, true) => 5,
        }
    }

    /// The key that signs at `wall`: the last to begin of those whose time it is, and the first
    /// in the configuration of those that begin together.
    fn current(&self, wall: u64) -> Option<&Key> {
        let now = self.keys.iter().filter(|k| k.signs.contains(&wall));
        now.rev().max_by_key(|k| k.signs.start)
    }

    /// The octets of `packet` with an Authentication Section numbered
    /// `sequence`; `None` if no key is for the time `wall`.
    pub(crate) fn sign(&self, packet: &Packet, sequence: u32, wall: u64) -> Option<Vec<u8>> {
        let key = self.current(wall)?;
        let digest = self.method.hash();
        let head = if digest.is_some() { 8 } else { 3 };
        // invariant: at most 28.
        let length = u8::try_from(head + key.octets.len()).unwrap_or(u8::MAX);
        let mut out = packet.header(length);
        out.extend_from_slice(&[self.kind(), length, key.id]);
        let Some(hash) = digest else {
            out.extend_from_slice(&key.octets);
            return Some(out);
        };
        out.push(0);
        out.extend_from_slice(&sequence.to_be_bytes());
        let digest = hash.digest(&[&out, &key.octets]);
        out.extend_from_slice(digest.as_bytes());
        Some(out)
    }

    /// The Sequence Number of the packet in `octets`, whose Authentication
    /// Section is `section`; `None` if the packet is not signed with one of our
    /// keys for the time `wall`.
    pub(crate) fn verify(&self, octets: &[u8], section: &[u8], wall: u64) -> Option<Numbered> {
        let [kind, length, id, rest @ ..] = section else {
            return None;
        };
        if *kind != self.kind() || usize::from(*length) != section.len() {
            return None;
        }
        let ours = |k: &&Key| k.id == *id && k.accepted.contains(&wall);
        let mut keys = self.keys.iter().filter(ours);
        let Some(hash) = self.method.hash() else {
            // In constant time all the same, though the password went in the clear.
            let is_it = |k: &Key| {
                let differs = k.octets.iter().zip(rest).fold(0, |d, (a, b)| d | (a ^ b));
                k.octets.len() == rest.len() && differs == 0
            };
            return keys.any(is_it).then_some(Numbered::No);
        };
        // The Reserved octet is "ignored on receipt".
        let [_, s0, s1, s2, s3, digest @ ..] = rest else {
            return None;
        };
        let signed = octets.get(..DIGEST_AT)?;
        keys.any(|k| hash.digest(&[signed, &k.octets]).matches(digest))
            .then(|| Numbered::By(u32::from_be_bytes([*s0, *s1, *s2, *s3])))
    }

    /// Whether a packet numbered `sequence` may follow the one numbered
    /// `last`: §6.7.3 and §6.7.4, up to three times Detect Mult ahead "when treated as
    /// an unsigned 32-bit circular number space", and the same one again
    /// only if it is not meticulous.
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

    const METHODS: [Method; 3] = [Method::Simple, Method::Md5, Method::Sha1];

    fn auth(method: Method, meticulous: bool) -> Auth {
        Auth {
            method,
            meticulous,
            keys: vec![Key::new(method, 7, b"secret").unwrap()],
        }
    }

    /// The packet of the figures' tests.
    fn a_packet() -> Packet {
        Packet::decode(&[
            0x20, 0x40, 3, 24, 0, 0, 0, 1, 0, 0, 0, 0, 0, 15, 66, 64, 0, 4, 147, 224, 0, 0, 0, 0,
        ])
        .unwrap()
        .0
    }

    /// The Sequence Number of what `a` takes at `wall`, 0 for a simple password.
    fn verify(a: &Auth, b: &[u8], wall: u64) -> Option<u32> {
        let (_, section) = Packet::decode(b).ok()?;
        a.verify(b, section?, wall).map(|n| match n {
            Numbered::By(n) => n,
            Numbered::No => 0,
        })
    }

    #[test]
    fn a_key_is_as_long_as_the_field_at_most_and_is_not_shown() {
        for (method, most) in METHODS.into_iter().zip([16, 16, 20]) {
            assert_eq!(Key::new(method, 1, b""), None);
            assert_eq!(Key::new(method, 1, &vec![1; most + 1]), None);
            assert!(Key::new(method, 1, &vec![1; most]).is_some());
        }
        assert_eq!(format!("{:?}", auth(Method::Sha1, true).keys[0]), "Key(7)");
    }

    /// §4.4's layout, and the hash of the packet with the padded key in the
    /// place of the hash, worked out with Python's `hashlib`.
    #[test]
    fn the_section_is_laid_out_as_in_the_figure() {
        let p = a_packet();
        let b = auth(Method::Sha1, true).sign(&p, 0x0102_0304, 0).unwrap();
        assert_eq!(b.len(), 52);
        assert_eq!((b[1], b[3]), (0x44, 52));
        assert_eq!(b[24..32], [5, 28, 7, 0, 1, 2, 3, 4]);
        assert_eq!(
            crate::hex(&b[32..]),
            "5244fb4c4cb278703517bd224ddb61d8e797d8b4"
        );
        assert_eq!(auth(Method::Sha1, false).sign(&p, 1, 0).unwrap()[24], 4);
    }

    /// The same for §4.3, and for §4.2, whose password is not padded.
    #[test]
    fn the_sections_of_the_others_are_laid_out_as_in_the_figures() {
        let p = a_packet();
        let b = auth(Method::Md5, true).sign(&p, 0x0102_0304, 0).unwrap();
        assert_eq!((b.len(), b[1], b[3]), (48, 0x44, 48));
        assert_eq!(b[24..32], [3, 24, 7, 0, 1, 2, 3, 4]);
        assert_eq!(crate::hex(&b[32..]), "d56c4ce65a6c989db63e9e31547b8207");
        assert_eq!(auth(Method::Md5, false).sign(&p, 1, 0).unwrap()[24], 2);
        let b = auth(Method::Simple, false).sign(&p, 1, 0).unwrap();
        assert_eq!((b[1], b[3]), (0x44, 33));
        assert_eq!(&b[24..], b"\x01\x09\x07secret");
    }

    /// Each key signs, and is taken, at its own time; the last to begin signs.
    #[test]
    fn keys_have_their_time() {
        for method in METHODS {
            let key = |id, secret: &[u8], signs, accepted| Key {
                signs,
                accepted,
                ..Key::new(method, id, secret).unwrap()
            };
            let both = Auth {
                method,
                meticulous: false,
                keys: vec![
                    key(1, b"one", 0..200, 0..210),
                    key(2, b"two", 100..300, 90..300),
                ],
            };
            let id = |wall| both.sign(&a_packet(), 1, wall).map(|b| b[26]);
            assert_eq!(
                [99, 100, 199, 299].map(id),
                [Some(1), Some(2), Some(2), Some(2)]
            );
            assert_eq!(id(300), None);
            let old = both.sign(&a_packet(), 0, 99).unwrap();
            assert_eq!(verify(&both, &old, 209), Some(0));
            assert_eq!(verify(&both, &old, 210), None);
            let new = both.sign(&a_packet(), 0, 100).unwrap();
            assert_eq!(verify(&both, &new, 89), None);
            assert_eq!(verify(&both, &new, 90), Some(0));
        }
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
            let follows = |m| auth(Method::Md5, m).follows(last, next, three);
            assert_eq!((follows(false), follows(true)), (keyed, meticulous));
        }
    }

    proptest! {
        #![proptest_config(crate::proptest_config(256))]

        #[test]
        fn only_what_was_signed_with_the_key_verifies(
            p in packet(), sequence: u32, meticulous: bool, which in 0usize..3, at in 0usize..52,
            bit in 0u32..8,
        ) {
            let a = auth(METHODS[which], meticulous);
            let has_digest = a.method != Method::Simple;
            let mut b = a.sign(&p, sequence, 0).unwrap();
            prop_assert_eq!(verify(&a, &b, 0), Some(if has_digest { sequence } else { 0 }));
            for (id, secret) in [(7, b"Secret"), (8, b"secret")] {
                let keys = vec![Key::new(a.method, id, secret).unwrap()];
                prop_assert_eq!(verify(&Auth { keys, ..a.clone() }, &b, 0), None);
            }
            let other = Auth { meticulous: !meticulous, ..a.clone() };
            prop_assert_eq!(verify(&other, &b, 0).is_some(), !has_digest);
            // A password says nothing of the rest of the packet.
            let at = if has_digest { at % b.len() } else { HEADER + at % (b.len() - HEADER) };
            b[at] ^= 1 << bit;
            prop_assert_eq!(verify(&a, &b, 0), None);
        }
    }
}
