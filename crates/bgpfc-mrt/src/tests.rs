//! What is written, octet by octet from the figures of RFC 6396 and RFC
//! 8050, and read again.

use std::net::{Ipv4Addr, Ipv6Addr};

use bgpfc_wire::attribute::{Origin, Partial};
use bgpfc_wire::types::Asn;
use proptest::prelude::*;

use super::*;
use crate::{Peer, Record, Records, parse_record};

fn at(seconds: u64, micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds) + Duration::from_micros(micros)
}

/// 0x68000000.
const T: u64 = 1_744_830_464;

fn session() -> Session {
    Session {
        peer_as: Asn(64_500),
        local_as: Asn(4_200_000_000),
        peer: "192.0.2.2".parse().unwrap(),
        local: Some("192.0.2.1".parse().unwrap()),
    }
}

/// The records of `bytes`, parsed.
fn read<T>(bytes: &[u8], mut each: impl FnMut(Record<'_>) -> T) -> Vec<T> {
    let mut records = Records::new(bytes);
    let mut out = Vec::new();
    while let Some((kind, subtype, body)) = records.next_record().unwrap() {
        out.push(each(parse_record(kind, subtype, body).unwrap()));
    }
    out
}

/// RFC 6396 §4.3.1, figures 6 and 7.
#[test]
fn a_peer_index_is_laid_out_as_in_the_figures() {
    let index = PeerIndex {
        collector: Ipv4Addr::new(198, 51, 100, 1),
        view: "v".to_owned(),
        peers: vec![
            Peer {
                bgp_id: Ipv4Addr::new(10, 0, 0, 1),
                addr: "192.0.2.2".parse().unwrap(),
                asn: Asn(64_500),
            },
            Peer {
                bgp_id: Ipv4Addr::new(10, 0, 0, 2),
                addr: "2001:db8::2".parse().unwrap(),
                asn: Asn(4_200_000_000),
            },
        ],
    };
    let mut out = Vec::new();
    peer_index(&mut out, at(T, 7), &index).unwrap();
    #[rustfmt::skip]
    let expected = [
        0x68, 0, 0, 0,  0, 13,  0, 1,  0, 0, 0, 47,
        198, 51, 100, 1,  0, 1, b'v',  0, 2,
        2,  10, 0, 0, 1,  192, 0, 2, 2,  0, 0, 0xfb, 0xf4,
        3,  10, 0, 0, 2,  0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        0xfa, 0x56, 0xea, 0,
    ];
    assert_eq!(out, expected);
    let read = read(&out, |r| match r {
        Record::PeerIndex(p) => p,
        r => panic!("{r:?}"),
    });
    assert_eq!(read, [index]);
}

/// RFC 6396 §4.3.2, §4.3.4 (figures 8 and 10) and RFC 8050 §4.1 (figure 1).
#[test]
fn routes_with_and_without_path_identifiers_have_records_of_their_own() {
    let entry = |peer, path_id| NewEntry {
        peer,
        path_id,
        originated: at(1, 0),
        attributes: &[0x40, 1, 1, 0],
    };
    let entries = [
        entry(0, None),
        entry(1, Some(PathId(9))),
        entry(1, Some(PathId(10))),
        entry(2, None),
    ];
    let (mut out, mut sequence) = (Vec::new(), u32::MAX);
    ribs(
        &mut out,
        at(T, 0),
        &mut sequence,
        "198.51.96.0/20".parse().unwrap(),
        &entries,
    )
    .unwrap();
    #[rustfmt::skip]
    let expected = [
        0x68, 0, 0, 0,  0, 13,  0, 2,  0, 0, 0, 34,
        0xff, 0xff, 0xff, 0xff,  20, 198, 51, 96,  0, 2,
        0, 0,  0, 0, 0, 1,  0, 4,  0x40, 1, 1, 0,
        0, 2,  0, 0, 0, 1,  0, 4,  0x40, 1, 1, 0,
        0x68, 0, 0, 0,  0, 13,  0, 8,  0, 0, 0, 42,
        0, 0, 0, 0,  20, 198, 51, 96,  0, 2,
        0, 1,  0, 0, 0, 1,  0, 0, 0, 9,  0, 4,  0x40, 1, 1, 0,
        0, 1,  0, 0, 0, 1,  0, 0, 0, 10,  0, 4,  0x40, 1, 1, 0,
    ];
    assert_eq!(out, expected);
    assert_eq!(sequence, 1);
    let read = read(&out, |r| match r {
        Record::Rib(r) => (
            r.sequence,
            r.entries
                .iter()
                .map(|e| (e.peer, e.path_id))
                .collect::<Vec<_>>(),
        ),
        r => panic!("{r:?}"),
    });
    assert_eq!(
        read,
        [
            (u32::MAX, vec![(0, None), (2, None)]),
            (0, vec![(1, Some(PathId(9))), (1, Some(PathId(10)))])
        ]
    );

    let long = vec![0; 65_536];
    let too_long = NewEntry {
        attributes: &long,
        ..entry(0, None)
    };
    let before = out.clone();
    let prefix = "::/0".parse().unwrap();
    assert_eq!(
        ribs(&mut out, at(T, 0), &mut sequence, prefix, &[too_long]),
        Err(EntryTooLong)
    );
    assert_eq!((out, sequence), (before, 1));
}

/// RFC 6396 §4.3.4: "only the Next Hop Address Length and Next Hop Address
/// fields are included".
#[test]
fn the_next_hop_stands_where_its_attribute_would() {
    let list = [
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::MultiExitDisc(5),
        PathAttribute::OnlyToCustomer(Asn(1)),
    ];
    let v4 = NextHop::Ipv4(Ipv4Addr::new(192, 0, 2, 2));
    assert_eq!(
        attributes(Afi::Ipv4, v4, (&list, Partial::NONE)).unwrap(),
        [
            0x40, 1, 1, 0, 0x40, 3, 4, 192, 0, 2, 2, 0x80, 4, 4, 0, 0, 0, 5, 0xc0, 35, 4, 0, 0, 0,
            1
        ]
    );
    let global: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let v6 = NextHop::Ipv6 {
        global,
        link_local: None,
    };
    let expected = |afi| {
        let mut b = vec![0x40, 1, 1, 0, 0x80, 4, 4, 0, 0, 0, 5, 0x80, 14, 17, 16];
        b.extend(global.octets());
        b.extend([0xc0, 35, 4, 0, 0, 0, 1]);
        assert_eq!(attributes(afi, v6, (&list, Partial::NONE)).unwrap(), b);
    };
    expected(Afi::Ipv6);
    // RFC 8950.
    expected(Afi::Ipv4);
    // And last where nothing comes after it.
    let b = attributes(Afi::Ipv4, v4, (&list[..1], Partial::NONE)).unwrap();
    assert_eq!(b, [0x40, 1, 1, 0, 0x40, 3, 4, 192, 0, 2, 2]);
    // With the Partial bit that it came with.
    let partial = Partial::those(|c| c == 35);
    let b = attributes(Afi::Ipv4, v4, (&list[2..], partial)).unwrap();
    assert_eq!(b[7..], [0xe0, 35, 4, 0, 0, 0, 1]);
}

/// A message with `body`.
fn bgp(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![0xff; 16];
    m.extend(short(body.len() + 19));
    m.push(kind);
    m.extend(body);
    m
}

/// RFC 6396 §3, §4.4.2 to §4.4.4 (figures 2 and 11 to 14).
#[test]
fn messages_and_state_changes_are_laid_out_as_in_the_figures() {
    let keepalive = bgp(4, &[]);
    let m = |four_octet_as| Message {
        octets: &keepalive,
        four_octet_as,
        add_path: &[],
    };
    let mut out = Vec::new();
    message(&mut out, at(T, 1), &session(), &m(true));
    #[rustfmt::skip]
    let mut expected = vec![
        0x68, 0, 0, 0,  0, 17,  0, 4,  0, 0, 0, 43,  0, 0, 0, 1,
        0, 0, 0xfb, 0xf4,  0xfa, 0x56, 0xea, 0,  0, 0,  0, 1,
        192, 0, 2, 2,  192, 0, 2, 1,
    ];
    expected.extend(&keepalive);
    assert_eq!(out, expected);

    // The same for those who know no microseconds, once or twice.
    for _ in 0..2 {
        without_microseconds(&mut out);
        let head = [0x68, 0, 0, 0, 0, 16, 0, 4, 0, 0, 0, 39];
        assert_eq!((&out[..12], &out[12..]), (&head[..], &expected[16..]));
    }

    // Ours does not fit two octets: AS_TRANS (RFC 6793).
    out.clear();
    message(&mut out, at(T, 1), &session(), &m(false));
    assert_eq!(out[6..12], [0, 1, 0, 0, 0, 39]);
    assert_eq!(out[16..20], [0xfb, 0xf4, 0x5b, 0xa0]);

    out.clear();
    let change = StateChange {
        session: Session {
            peer: "2001:db8::2".parse().unwrap(),
            local: None,
            ..session()
        },
        old: 5,
        new: 6,
    };
    state_change(&mut out, at(T, 999_999), &change);
    assert_eq!(out[6..16], [0, 5, 0, 0, 0, 52, 0, 0x0f, 0x42, 0x3f]);
    assert_eq!(out[24..28], [0, 0, 0, 2]);
    assert_eq!(out[60..], [0, 5, 0, 6]);
    let read = read(&out, |r| match r {
        Record::StateChange(c) => c,
        r => panic!("{r:?}"),
    });
    assert_eq!(read, [change]);
}

/// RFC 8050 §3: only what has Path Identifiers is marked so.
#[test]
fn the_subtype_says_whether_there_are_path_identifiers() {
    let v4 = [AddressFamily::IPV4_UNICAST];
    let v6 = [AddressFamily::IPV6_UNICAST];
    let with_ids = |octets: &[u8], add_path: &[AddressFamily]| {
        let mut out = Vec::new();
        let m = Message {
            octets,
            four_octet_as: true,
            add_path,
        };
        message(&mut out, at(T, 0), &session(), &m);
        read(&out, |r| match r {
            Record::Message {
                path_ids,
                octets: o,
                ..
            } => {
                assert_eq!(o, octets);
                path_ids
            }
            r => panic!("{r:?}"),
        })[0]
    };
    let nlri = bgp(2, &[0, 0, 0, 0, 0, 0, 0, 1, 8, 10]);
    let withdrawn = bgp(2, &[0, 6, 0, 0, 0, 1, 8, 10, 0, 0]);
    let mp_unreach_v6 = bgp(2, &[0, 0, 0, 6, 0x80, 15, 3, 0, 2, 1]);
    for m in [&nlri, &withdrawn] {
        assert!(with_ids(m, &v4));
        assert!(!with_ids(m, &v6));
        assert!(!with_ids(m, &[]));
    }
    assert!(with_ids(&mp_unreach_v6, &v6));
    assert!(!with_ids(&mp_unreach_v6, &v4));
    // No UPDATE, and none that can be read.
    assert!(!with_ids(&bgp(4, &[]), &v4));
    assert!(!with_ids(&bgp(2, &[0, 9, 1]), &v4));
    assert!(!with_ids(&bgp(2, &[0, 0, 0, 2, 0x80, 15]), &v6));
    assert!(!with_ids(&[], &v4));
}

/// Times the format cannot hold are the nearest it can.
#[test]
fn times_stay_in_range() {
    assert_eq!(unix(UNIX_EPOCH - Duration::from_secs(1)), (0, 0));
    assert_eq!(unix(at(1 << 33, 5)), (u32::MAX, 5));
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: if cfg!(miri) { 4 } else { 256 },
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// A reader of whatever file neither panics nor runs away.
    #[test]
    fn no_record_panics_the_reader(
        kind in prop_oneof![Just(13u16), Just(16), Just(17), any::<u16>()],
        subtype in 0u16..12,
        body in proptest::collection::vec(any::<u8>(), 0..80),
    ) {
        let _ = parse_record(kind, subtype, &body);
        let m = Message { octets: &body, four_octet_as: true, add_path: &[AddressFamily::IPV4_UNICAST] };
        message(&mut Vec::new(), UNIX_EPOCH, &session(), &m);
    }
}
