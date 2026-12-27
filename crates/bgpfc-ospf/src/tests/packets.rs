//! The layout of packets and LSAs, and what cannot be read.

use std::cmp::Ordering::{Equal, Greater, Less};
use std::net::IpAddr;

use bgpfc_crypto::Hash;
use bgpfc_wire::types::Afi;
use proptest::prelude::*;

use super::{p, rid};
use crate::Version;
use crate::auth::{Auth, How, Key, Refused};
use crate::body::{ExternalBody, IntraPrefixBody, LinkBody, RouterBody, read_summary};
use crate::lsa::{HEADER, LsType, Lsa, LsaHeader, LsaKey};
use crate::packet::{Body, Frame, Hello, Options, encode};

/// A Hello from 10.0.0.1 in area 0.0.0.1: RFC 2328 §A.3.1, §A.3.2.
const HELLO_V2: [u8; 48] = [
    2, 1, 0, 48, 10, 0, 0, 1, 0, 0, 0, 1, 0x26, 0x95, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // header
    255, 255, 255, 0, 0, 10, 2, 1, 0, 0, 0, 40, // mask, interval, options, priority, dead
    192, 0, 2, 1, 0, 0, 0, 0, 10, 0, 0, 2, // designated, backup, heard
];

/// The same in version 3: RFC 5340 §A.3.1, §A.3.2.
const HELLO_V3: [u8; 40] = [
    3, 1, 0, 40, 10, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, // header
    0, 0, 0, 7, 1, 0, 0, 0x13, 0, 10, 0, 40, // interface, priority, options, interval, dead
    10, 0, 0, 1, 0, 0, 0, 0, 10, 0, 0, 2, // designated, backup, heard
];

#[test]
fn a_hello_is_laid_out_as_in_the_figures() {
    let hello = |version| Hello {
        mask: if version == Version::V2 { 24 } else { 0 },
        interface: if version == Version::V2 { 0 } else { 7 },
        interval: 10,
        options: Options(if version == Version::V2 { 2 } else { 0x13 }),
        priority: 1,
        dead: 40,
        designated: if version == Version::V2 {
            [192, 0, 2, 1].into()
        } else {
            rid(1)
        },
        backup: [0; 4].into(),
        heard: vec![rid(2)],
    };
    for (version, octets) in [(Version::V2, &HELLO_V2[..]), (Version::V3, &HELLO_V3)] {
        let frame = Frame::read(version, octets).unwrap();
        assert_eq!(
            (frame.header.router, frame.header.area),
            (rid(1), [0, 0, 0, 1].into())
        );
        assert_eq!(frame.body().unwrap(), Body::Hello(hello(version)));
        let mut again = encode(frame.header, &Body::Hello(hello(version)));
        let source: IpAddr = [192, 0, 2, 1].into();
        Auth::None.sign(version, &mut again, (source, 0), 1);
        assert_eq!(again, octets);
        assert!(version == Version::V3 || frame.is_intact());
    }
    let mut wrong = HELLO_V2;
    wrong[30] = 0;
    assert!(!Frame::read(Version::V2, &wrong).unwrap().is_intact());
}

const SHORT: &str = "a secret";
const LONG: &str = "a secret of more octets than the digest of SHA-1 has";

/// Digests that another program computed from the text of RFC 5709 §3.3 and RFC 7166
/// §4.5: `sign` makes them, and `verify` takes them and nothing else.
const SIGNED: [(Version, Hash, &str, &str); 18] = [
    (
        Version::V2,
        Hash::Md5,
        SHORT,
        "0461ea1d829f3ef40a2c15de23b2910b",
    ),
    (
        Version::V2,
        Hash::Md5,
        LONG,
        "f1f5f1876ea696c3f6e705540965e096",
    ),
    (
        Version::V2,
        Hash::Sha1,
        SHORT,
        "fbe5fc2023c73a2543eab19135a7c0ac8dc2b619",
    ),
    (
        Version::V3,
        Hash::Sha1,
        SHORT,
        "e36d2402fe265593c8494e33d844d070a6b6c390",
    ),
    (
        Version::V2,
        Hash::Sha1,
        LONG,
        "d4b88e515241ab153e935f969a5418785e8d8d97",
    ),
    (
        Version::V3,
        Hash::Sha1,
        LONG,
        "77fb50fbdde16b4c0a38157e685ba3595098ba11",
    ),
    (
        Version::V2,
        Hash::Sha256,
        SHORT,
        "887f2c1790df066763ca801b25e5bd146a756a2da55f2afd39007e3e84474a41",
    ),
    (
        Version::V3,
        Hash::Sha256,
        SHORT,
        "f5a18d0bc919504dbf1c7db3cd6560ec328adbcfd8bd3dffe4c2146a445c67ab",
    ),
    (
        Version::V2,
        Hash::Sha256,
        LONG,
        "caeeefca332086f72641f5780c50a42a33ce98d95376603c6622ed02b6bc0c5e",
    ),
    (
        Version::V3,
        Hash::Sha256,
        LONG,
        "98c58efdcdba993e2dbe97b3fd3a29e2730fde87e224d618df8d491d6501182d",
    ),
    (
        Version::V2,
        Hash::Sha384,
        SHORT,
        "5e1acd046bad07f4826b8777831e2b28f0422ef09ed1014d4399c6c2d9a581a88386fe25aa5e10226e2650d4ea8958f8",
    ),
    (
        Version::V3,
        Hash::Sha384,
        SHORT,
        "d5c45a85e0dd37a54d3094361d2fd52f1313461b7a94d85ed40db3238407cce06bb7491e81131b1c90579a2ae7a47886",
    ),
    (
        Version::V2,
        Hash::Sha384,
        LONG,
        "01a5717748cd312e98bd971d8e1d37553b75f7f9c0a05874f3016f32dd061ed61c9b97b2e8c2e4eeef4bde1cb5f229a5",
    ),
    (
        Version::V3,
        Hash::Sha384,
        LONG,
        "cd6be8df320c41d4d58be5fe23d5a1d68f23ef36a6b3446d8cb30dacb400f5837d18465f8736d43a3c82fc5fb0469b5e",
    ),
    (
        Version::V2,
        Hash::Sha512,
        SHORT,
        "2f3cb5ab633d6b4ec57910aa61e6c5c67d89302d38f786b7ed72ede86034c61a948ee6c37b951d3addba1b38f6f4541d31eeba62f5c50e404fb779f35dd76663",
    ),
    (
        Version::V3,
        Hash::Sha512,
        SHORT,
        "1b53b991624fb4302385ee566257057a9767e494a9021dc42ac36eb1e867324599a3009a229aa39715a1b5a3b7a878b2c3fcdd3c3144fd29c4ccd60859bb7139",
    ),
    (
        Version::V2,
        Hash::Sha512,
        LONG,
        "6e5b409c779d10e266cf3559ee3dd1de4758bedc96d7f20ed07c906afccf3fd8e4f566b208258b8468efe075d5b0fd503fc9db86a2c094d6148c83448f7a7107",
    ),
    (
        Version::V3,
        Hash::Sha512,
        LONG,
        "0317537537e8c7ff31ce56b97e0e633d343d72f96fb96af5463f2e7f86536638ea7db11588c65c41c430591c7c88500b578e07c032b2a0c96d091479f743f104",
    ),
];

#[test]
fn packets_are_signed_as_the_rfcs_say() {
    let source: IpAddr = "fe80::1".parse().unwrap();
    for (version, hash, secret, digest) in SIGNED {
        let how = if hash == Hash::Md5 {
            How::Keyed(hash)
        } else {
            How::Hmac(hash)
        };
        let key = |id, secret: &str| Key {
            id,
            how,
            secret: secret.as_bytes().to_vec(),
            signs: Key::EVER,
            accepted: Key::EVER,
        };
        let auth = Auth::Keys(vec![key(7, secret)]);
        let mut packet = match version {
            Version::V2 => HELLO_V2.to_vec(),
            Version::V3 => HELLO_V3.to_vec(),
        };
        if version == Version::V2 {
            packet[12..14].fill(0);
        }
        auth.sign(version, &mut packet, (source, 0x6500_0001), 1);
        let octets = &packet[packet.len() - hash.len()..];
        let digest = digest.as_bytes().as_chunks::<2>().0.iter();
        let digest = digest.map(|h| u8::from_str_radix(str::from_utf8(h).unwrap(), 16).unwrap());
        assert!(octets.iter().copied().eq(digest), "{version:?} {hash:?}");
        let verify = |auth: &Auth, packet: &[u8]| {
            auth.verify(&Frame::read(version, packet).unwrap(), source, 1)
        };
        assert_eq!(verify(&auth, &packet), Ok(Some(0x6500_0001)));
        // One key of several, a wrong one, one that is not there, and none.
        let several = Auth::Keys(vec![key(1, "x"), key(7, "y"), key(7, secret)]);
        assert!(verify(&several, &packet).is_ok());
        let wrong = Auth::Keys(vec![key(7, "wrong")]);
        assert_eq!(verify(&wrong, &packet), Err(Refused::Digest));
        assert_eq!(
            verify(&Auth::Keys(vec![key(8, secret)]), &packet),
            Err(Refused::Key)
        );
        let mut torn = packet.clone();
        torn[20] ^= 1;
        assert!(verify(&auth, &torn).is_err());
        assert!(verify(&auth, &packet[..packet.len() - 1]).is_err());
        let unsigned = if version == Version::V2 {
            &HELLO_V2[..]
        } else {
            &HELLO_V3
        };
        assert_eq!(verify(&auth, unsigned), Err(Refused::Type));
    }
}

/// What BIRD signs with a key that is longer than a digest and no longer than a block, which it does
/// not hash, is taken; and the digests of it with the secret after the packet.
#[test]
fn what_bird_signs_is_taken() {
    let source: IpAddr = "fe80::1".parse().unwrap();
    let long = b"a secret of forty octets, less than 64..";
    for version in [Version::V2, Version::V3] {
        let key = |how| Key {
            id: 7,
            how,
            secret: long.to_vec(),
            signs: Key::EVER,
            accepted: Key::EVER,
        };
        let auth = Auth::Keys(vec![key(How::Hmac(Hash::Sha1))]);
        let mut packet = match version {
            Version::V2 => HELLO_V2.to_vec(),
            Version::V3 => HELLO_V3.to_vec(),
        };
        let len = packet.len();
        auth.sign(version, &mut packet, (source, 9), 1);
        let at = packet.len() - 20;
        // RFC 5709 §3.3: "Apad", which begins with the address in version 3 (RFC 7166 §4.5).
        let mut pad = [0x87, 0x8f, 0xe1, 0xf3].repeat(5);
        let mut secret = long.to_vec();
        if version == Version::V3 {
            let IpAddr::V6(a) = source else { panic!() };
            pad[..16].copy_from_slice(&a.octets());
            pad[16..].copy_from_slice(&[0x87, 0x8f, 0xe1, 0xf3]);
            secret.extend([0, 1]);
        }
        let theirs = Hash::Sha1.hmac(&secret, &[&packet[..at], &pad]);
        assert_ne!(&packet[at..], theirs.as_bytes());
        packet[at..].copy_from_slice(theirs.as_bytes());
        let verify = |auth: &Auth, packet: &[u8]| {
            auth.verify(&Frame::read(version, packet).unwrap(), source, 1)
        };
        assert_eq!(verify(&auth, &packet), Ok(Some(9)), "{version:?}");
        packet[at] ^= 1;
        assert_eq!(verify(&auth, &packet), Err(Refused::Digest));
        if version == Version::V2 {
            let auth = Auth::Keys(vec![key(How::Keyed(Hash::Sha1))]);
            let mut packet = HELLO_V2.to_vec();
            auth.sign(version, &mut packet, (source, 9), 1);
            let digest = Hash::Sha1.digest(&[&packet[..len], &long[..20]]);
            assert_eq!(&packet[len..], digest.as_bytes());
            assert_eq!(verify(&auth, &packet), Ok(Some(9)));
        }
    }
}

#[test]
fn the_checksum_is_that_of_iso_8473() {
    let header = LsaHeader {
        age: 1,
        options: 2,
        key: LsaKey::new(LsType::ROUTER, 0x0a00_0001, rid(1)),
        sequence: crate::lsa::FIRST_SEQUENCE,
        checksum: 0,
        len: 0,
    };
    let lsa = Lsa::build(Version::V2, header, &[0, 0, 0, 0]);
    assert!(lsa.is_intact());
    // RFC 1008 §7's sums, by hand: both are zero modulo 255 over all but the age.
    let (mut a, mut b) = (0u32, 0u32);
    for octet in &lsa.as_bytes()[2..] {
        a += u32::from(*octet);
        b += a;
    }
    assert_eq!((a % 255, b % 255), (0, 0));
    for i in 2..lsa.as_bytes().len() {
        let mut octets = lsa.as_bytes().to_vec();
        octets[i] ^= 0x10;
        let len = octets.len();
        let mut r = bgpfc_wire::reader::Reader::new(&octets);
        if let Ok(other) = Lsa::read(Version::V2, &mut r) {
            assert!(
                !other.is_intact() || len != other.as_bytes().len(),
                "octet {i}"
            );
        }
    }
}

#[test]
fn the_later_instance_is_found() {
    // RFC 2328 §13.1.
    let old = LsaHeader {
        age: 100,
        options: 0,
        key: LsaKey::new(LsType::ROUTER, 0, rid(1)),
        sequence: 5,
        checksum: 9,
        len: 24,
    };
    for (new, order) in [
        (old, Equal),
        (
            LsaHeader {
                sequence: 6,
                checksum: 0,
                ..old
            },
            Greater,
        ),
        (
            LsaHeader {
                sequence: -1,
                ..old
            },
            Less,
        ),
        (
            LsaHeader {
                checksum: 10,
                ..old
            },
            Greater,
        ),
        (LsaHeader { age: 3600, ..old }, Greater),
        (LsaHeader { age: 1000, ..old }, Equal),
        (LsaHeader { age: 1001, ..old }, Less),
    ] {
        assert_eq!(new.recency(&old), order, "{new:?}");
        assert_eq!(old.recency(&new), order.reverse());
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: if cfg!(miri) { 8 } else { 512 }, failure_persistence: None, ..ProptestConfig::default() })]

    /// What is in an LSA is read or refused, and what was read is written the same.
    #[test]
    fn bodies_are_written_as_they_are_read(body in prop::collection::vec(any::<u8>(), 0..80)) {
        for version in [Version::V2, Version::V3] {
            if let Ok(b) = RouterBody::read(version, 0, &body) {
                let again = RouterBody::read(version, 0, &b.write(version)).unwrap();
                prop_assert_eq!(&again.links, &b.links);
            }
            for afi in [Afi::Ipv4, Afi::Ipv6] {
                let _ = read_summary(version, afi, 7, &body);
                if let Ok(b) = ExternalBody::read(version, afi, (0, 0), &body) {
                    prop_assert_eq!(ExternalBody::read(version, afi, (0, 0), &b.write(version)), Ok(b));
                }
                if let Ok(b) = LinkBody::read(afi, &body) {
                    prop_assert_eq!(LinkBody::read(afi, &b.write()), Ok(b));
                }
                if let Ok(b) = IntraPrefixBody::read(afi, &body) {
                    prop_assert_eq!(IntraPrefixBody::read(afi, &b.write()), Ok(b));
                }
            }
        }
    }
}

#[test]
fn an_external_lsa_is_laid_out_as_in_the_figures() {
    // RFC 2328 §A.4.5; RFC 5340 §A.4.7.
    let external = ExternalBody {
        prefix: p("198.51.100.0/24"),
        options: 0,
        type_2: true,
        metric: 20,
        forward: Some([192, 0, 2, 1].into()),
        tag: 5,
    };
    let octets = [255, 255, 255, 0, 0x80, 0, 0, 20, 192, 0, 2, 1, 0, 0, 0, 5];
    assert_eq!(external.write(Version::V2), octets);
    let external = ExternalBody {
        prefix: p("2001:db8:a00::/40"),
        forward: None,
        ..external
    };
    let octets = [
        5, 0, 0, 20, 40, 0, 0, 0, 0x20, 1, 0x0d, 0xb8, 0x0a, 0, 0, 0, 0, 0, 0, 5,
    ];
    assert_eq!(external.write(Version::V3), octets);
    assert_eq!(HEADER, 20);
}
