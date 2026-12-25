//! The layout of packets and LSAs, and what cannot be read.

use std::cmp::Ordering::{Equal, Greater, Less};
use std::net::IpAddr;

use bgpfc_wire::types::Afi;
use proptest::prelude::*;

use super::{p, rid};
use crate::Version;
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
        crate::auth::Auth::None.sign(version, &mut again, source, 0);
        assert_eq!(again, octets);
        assert!(version == Version::V3 || frame.is_intact());
    }
    let mut wrong = HELLO_V2;
    wrong[30] = 0;
    assert!(!Frame::read(Version::V2, &wrong).unwrap().is_intact());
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
