//! Making and checking the signatures of a path.
//!
//! Implements: RFC 8205 §4.2 (adding a signature) and §5.2 (the validation algorithm), with the
//! algorithms of RFC 8608 §2.

use bgpfc_crypto::p256::{PublicKey, SigningKey};
use bgpfc_wire::bgpsec::{SecurePath, Verdict};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Asn};

use crate::keys::RouterKeys;

/// Whether every signature of `path` is right, of a route to `to` that was sent to the AS
/// `target`: the AS that the session it came in on has us by.
///
/// Only the algorithm suite there is counts, so a path without it, which a router has to treat as
/// unsigned, is [`Verdict::Unverified`]; [`SecurePath::known`] tells the two apart.
#[must_use]
pub fn verify(
    path: &SecurePath,
    keys: &RouterKeys,
    target: Asn,
    to: (AddressFamily, Prefix),
) -> Verdict {
    let Some(block) = path.known() else {
        return Verdict::Unverified;
    };
    let good = path.segments.iter().zip(&block.signatures).enumerate();
    // The last one first: it is the one that is new to whoever repeats an old path.
    let good = good.map(|(at, (segment, signature))| {
        let mut named = keys.find(segment.asn, signature.ski).peekable();
        if named.peek().is_none() {
            return false;
        }
        let octets = path.signed(block, at, target, to);
        named
            .filter_map(PublicKey::from_spki)
            .any(|key| key.verifies(&[&octets], &signature.octets))
    });
    if good.into_iter().all(|good| good) {
        Verdict::Valid
    } else {
        Verdict::NotValid
    }
}

/// Make the signature that is still to be made, that of the last AS, for a route to `to` that is
/// sent to the AS `target`. Whether there was one to make.
pub fn sign(
    path: &mut SecurePath,
    key: &SigningKey,
    target: Asn,
    to: (AddressFamily, Prefix),
) -> bool {
    let open = |b: &bgpfc_wire::bgpsec::SignatureBlock| {
        b.signatures.first().is_some_and(|s| s.octets.is_empty())
    };
    let Some(at) = path.blocks.iter().position(open) else {
        return false;
    };
    let octets = path.signed(&path.blocks[at], 0, target, to);
    if let Some(first) = path.blocks[at].signatures.first_mut() {
        first.ski = key.public().identifier();
        first.octets = key.sign(&[&octets]).into();
    }
    true
}

// Not under Miri, which has nothing to find in arithmetic and takes minutes for a signature.
#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;
    use crate::keys::RouterKey;

    fn hex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        let octet = |d: &[u8]| u8::from_str_radix(std::str::from_utf8(d).unwrap(), 16).unwrap();
        digits.chunks(2).map(octet).collect()
    }

    /// RFC 8608 §A.2: the keys of AS 64496 and AS 65536.
    const KEYS: [(u32, &str); 2] = [
        (
            64_496,
            "D8AA4DFBE2478F86E88A7451BF075565709C575AC1C136D081C540254CA440B9",
        ),
        (
            65_536,
            "6CB2E931B112F24554BCDCAAFD9553A9519A9AF33C023B60846A21FC95583172",
        ),
    ];

    fn key(i: usize) -> SigningKey {
        SigningKey::new(hex(KEYS[i].1).try_into().unwrap()).unwrap()
    }

    fn ring() -> RouterKeys {
        let mut all = RouterKeys::default();
        for (i, (asn, _)) in KEYS.iter().enumerate() {
            all.insert(RouterKey {
                asn: Asn(*asn),
                ski: key(i).public().identifier(),
                spki: key(i).public().spki().into(),
            });
        }
        all
    }

    /// The paths of RFC 8608 §A.3 and §A.4: they differ in the signatures, whose first half is
    /// that of one random number.
    fn example(second: &str, first: &str) -> SecurePath {
        let r = "3046022100EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716022100";
        SecurePath::decode(&hex(&format!(
            "000E 0100 00010000 0100 0000FBF0 00BF 01
             47F23BF1AB2F8A9D26864EBBD8DF2711C74406EC 0048 {r} {second}
             AB4D910F55CAE71A215EF3CAFE3ACC45B5EEC154 0048 {r} {first}"
        )))
        .unwrap()
    }

    #[test]
    fn the_examples_of_rfc_8608_are_valid() {
        let v4 = example(
            "90F2C129ABB2F39B6A07963BD555A87AB2B7333B7B91F1668FD8618C83FAC3F1",
            "8E21F60E44C6066C8B8A95A3C09D3AD4379585A2D728EEAD07A17ED7AA055ECA",
        );
        let v6 = example(
            "D1B94F6251046D2136A105B0F4727CC5BCD674D97D28E61B8F43BDDE91C30626",
            "E2A02C68FE53CB96934C781F5A14A2971979200C9156EDF855058E8053F4ACD3",
        );
        let to4 = (AddressFamily::IPV4_UNICAST, "192.0.2.0/24".parse().unwrap());
        let to6 = (
            AddressFamily::IPV6_UNICAST,
            "2001:db8::/32".parse().unwrap(),
        );
        let (us, keys) = (Asn(65_537), ring());
        assert_eq!(verify(&v4, &keys, us, to4), Verdict::Valid);
        assert_eq!(verify(&v6, &keys, us, to6), Verdict::Valid);
        // To another AS, for another prefix, with no key, and with one of another AS.
        assert_eq!(verify(&v4, &keys, Asn(65_538), to4), Verdict::NotValid);
        let more = (to4.0, "192.0.2.0/25".parse().unwrap());
        assert_eq!(verify(&v4, &keys, us, more), Verdict::NotValid);
        assert_eq!(
            verify(&v4, &RouterKeys::default(), us, to4),
            Verdict::NotValid
        );
        let mut other = v4.clone();
        other.segments[1].asn = Asn(64_497);
        assert_eq!(verify(&other, &keys, us, to4), Verdict::NotValid);
        // Every other thing that is signed.
        let mut counted = v4.clone();
        counted.segments[1].pcount = 2;
        assert_eq!(verify(&counted, &keys, us, to4), Verdict::NotValid);
        let mut flagged = v4.clone();
        flagged.segments[0].flags = 1;
        assert_eq!(verify(&flagged, &keys, us, to4), Verdict::NotValid);
        // An algorithm suite that we do not know is as no signature.
        let mut unknown = v4;
        unknown.blocks[0].suite = 2;
        assert_eq!(verify(&unknown, &keys, us, to4), Verdict::Unverified);
    }

    #[test]
    fn what_is_signed_is_valid() {
        let to = (AddressFamily::IPV4_UNICAST, "10.0.0.0/8".parse().unwrap());
        let keys = ring();
        let mut path = SecurePath::default().passed_on(Asn(64_496), 3);
        assert_eq!(verify(&path, &keys, Asn(65_536), to), Verdict::NotValid);
        assert!(sign(&mut path, &key(0), Asn(65_536), to));
        assert!(!sign(&mut path, &key(0), Asn(65_536), to));
        assert_eq!(verify(&path, &keys, Asn(65_536), to), Verdict::Valid);
        // On through a route server that does not count itself.
        let mut on = path.passed_on(Asn(65_536), 0);
        assert!(sign(&mut on, &key(1), Asn(7), to));
        assert_eq!(verify(&on, &keys, Asn(7), to), Verdict::Valid);
        assert_eq!(on.as_path().to_string(), "64496 64496 64496");
        // With the last AS cut away it is a path that nobody signed for the one after it.
        let mut cut = on.clone();
        cut.segments.remove(0);
        cut.blocks[0].signatures.remove(0);
        assert_eq!(verify(&cut, &keys, Asn(7), to), Verdict::NotValid);
        assert_eq!(verify(&cut, &keys, Asn(65_536), to), Verdict::Valid);
    }
}
