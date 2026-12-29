//! Messages laid out as in the figures of RFC 7854 §4, RFC 8671 §4 and RFC
//! 9069 §5, written out by hand, and read back.

use std::assert_matches;
use std::sync::LazyLock;
use std::time::{Duration, UNIX_EPOCH};

use proptest::prelude::*;

use super::*;

const NEIGHBOR: Peer = Peer::Neighbor {
    addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
    asn: Asn(65_551),
    router_id: Ipv4Addr::new(198, 51, 100, 7),
};
const LOC_RIB: Peer = Peer::LocRib {
    asn: Asn(64_500),
    router_id: Ipv4Addr::new(10, 0, 0, 1),
};
/// A KEEPALIVE stands in for BGP messages that are not looked into.
const PDU: [u8; 19] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0, 19, 4,
];

/// The time every message about [`NEIGHBOR`] has.
static AT: LazyLock<Option<SystemTime>> =
    LazyLock::new(|| UNIX_EPOCH.checked_add(Duration::new(0x0102_0304, 5_000)));

/// The per-peer header of [`NEIGHBOR`] at [`AT`].
fn header(flags: u8) -> Vec<u8> {
    let mut h = vec![0, flags];
    h.extend([0; 8]);
    h.extend([0; 12]);
    h.extend([192, 0, 2, 1]);
    h.extend([0, 1, 0, 15]);
    h.extend([198, 51, 100, 7]);
    h.extend([1, 2, 3, 4, 0, 0, 0, 5]);
    assert_eq!(h.len(), PEER_HEADER_LEN);
    h
}

/// That of [`LOC_RIB`] without a time.
fn loc_header() -> Vec<u8> {
    let mut h = vec![3];
    h.extend([0; 25]);
    h.extend([0, 0, 0xfb, 0xf4, 10, 0, 0, 1]);
    h.extend([0; 8]);
    h
}

fn whole(kind: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let len = u32::try_from(body.len() + HEADER_LEN).unwrap();
    [&[3][..], &len.to_be_bytes(), &[kind], &body].concat()
}

fn written(write: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut out = Vec::new();
    write(&mut out);
    out
}

fn read(octets: &[u8]) -> Message<'_> {
    let (message, len) = parse(octets).unwrap().unwrap();
    assert_eq!(len, octets.len());
    message
}

fn neighbor(flags: u8) -> PerPeer {
    PerPeer {
        peer: NEIGHBOR,
        flags,
        time: (0x0102_0304, 5),
    }
}

/// RFC 7854 §4.2, §4.6; RFC 8671 §4, §5.1.
#[test]
fn routes_say_which_table_they_are_of() {
    for (view, two_octet_as, flags) in [
        (View::PrePolicy, false, 0),
        (View::PrePolicy, true, 0x20),
        (View::PostPolicy, false, 0x40),
        (View::AdjRibOut, false, 0x50),
        (View::AdjRibOut, true, 0x70),
    ] {
        let route = Route {
            view,
            two_octet_as,
            time: *AT,
            update: &PDU,
        };
        let m = written(|o| route_monitoring(o, &NEIGHBOR, &route));
        assert_eq!(m, whole(0, &[&header(flags), &PDU]));
        assert_eq!(read(&m), Message::RouteMonitoring(neighbor(flags), &PDU));
    }
    // RFC 9069 §4.2: the Loc-RIB has flags of its own.
    let route = Route {
        view: View::PostPolicy,
        two_octet_as: false,
        time: None,
        update: &PDU,
    };
    let m = written(|o| route_monitoring(o, &LOC_RIB, &route));
    assert_eq!(m, whole(0, &[&loc_header(), &PDU]));
}

/// RFC 7854 §4.2: the V flag, and 16 octets of address.
#[test]
fn an_ipv6_neighbor_has_the_v_flag() {
    let addr: IpAddr = "2001:db8::1".parse().unwrap();
    let peer = Peer::Neighbor {
        addr,
        asn: Asn(1),
        router_id: Ipv4Addr::new(1, 1, 1, 1),
    };
    let session = Session {
        local: "2001:db8::2".parse().unwrap(),
        local_port: 179,
        remote_port: 1024,
        sent_open: PDU.to_vec(),
        received_open: PDU.to_vec(),
    };
    let m = written(|o| peer_up(o, &peer, None, &session));
    assert_eq!(m[HEADER_LEN + 1], 0x80);
    assert_eq!(m[HEADER_LEN + 10..][..4], [0x20, 0x01, 0x0d, 0xb8]);
    let Message::PeerUp(header, read, more) = read(&m) else {
        panic!()
    };
    assert_eq!((header.peer, read, more), (peer, session, vec![]));
}

/// RFC 7854 §4.10.
#[test]
fn a_session_that_came_up() {
    let session = Session {
        local: "192.0.2.2".parse().unwrap(),
        local_port: 0xc001,
        remote_port: 179,
        sent_open: PDU.to_vec(),
        received_open: PDU.to_vec(),
    };
    let m = written(|o| peer_up(o, &NEIGHBOR, *AT, &session));
    let local = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 2];
    let ports = [0xc0, 1, 0, 179];
    assert_eq!(m, whole(3, &[&header(0), &local, &ports, &PDU, &PDU]));
    assert_eq!(read(&m), Message::PeerUp(neighbor(0), session, vec![]));
}

/// RFC 9069 §5.2, §5.3.
#[test]
fn the_loc_rib_is_a_peer_with_a_name() {
    let name = [&[0, 3, 0, 6][..], b"global"].concat();
    let m = written(|o| loc_rib_up(o, &LOC_RIB, None, &PDU));
    let parts: [&[u8]; 5] = [&loc_header(), &[0; 20], &PDU, &PDU, &name];
    assert_eq!(m, whole(3, &parts));
    let global = vec![(3, "global".to_owned())];
    assert_matches!(read(&m), Message::PeerUp(_, _, more) if more == global);
    let m = written(|o| loc_rib_down(o, &LOC_RIB, None));
    assert_eq!(m, whole(2, &[&loc_header(), &[6], &name]));
    assert_matches!(read(&m), Message::LocRibDown(_, more) if more == global);
}

/// RFC 7854 §4.9.
#[test]
fn the_reasons_a_session_ends() {
    for (down, data) in [
        (
            Down::LocalNotification(PDU.to_vec()),
            [&[1][..], &PDU].concat(),
        ),
        (Down::LocalEvent(10), vec![2, 0, 10]),
        (
            Down::RemoteNotification(PDU.to_vec()),
            [&[3][..], &PDU].concat(),
        ),
        (Down::RemoteClosed, vec![4]),
        (Down::Deconfigured, vec![5]),
    ] {
        let m = written(|o| peer_down(o, &NEIGHBOR, *AT, &down));
        assert_eq!(m, whole(2, &[&header(0), &data]));
        assert_eq!(read(&m), Message::PeerDown(neighbor(0), down));
    }
}

/// RFC 7854 §4.8: 4-octet counters, 8-octet gauges, and those of a family.
#[test]
fn statistics_are_counters_and_gauges() {
    let stats = vec![
        Stat::Counter(stat::REJECTED, 258),
        Stat::Gauge(stat::ADJ_RIB_IN, 1 << 32 | 3),
        Stat::FamilyGauge(stat::ADJ_RIB_IN_FAMILY, AddressFamily::IPV6_UNICAST, 4),
    ];
    let m = written(|o| statistics(o, &NEIGHBOR, *AT, &stats));
    let parts: [&[u8]; 5] = [
        &header(0),
        &[0, 0, 0, 3],
        &[0, 0, 0, 4, 0, 0, 1, 2],
        &[0, 7, 0, 8, 0, 0, 0, 1, 0, 0, 0, 3],
        &[0, 9, 0, 11, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 4],
    ];
    assert_eq!(m, whole(1, &parts));
    assert_eq!(read(&m), Message::Statistics(neighbor(0), stats));
    // "At least one statistic MUST be carried in it."
    let none = written(|o| statistics(o, &NEIGHBOR, *AT, &[]));
    assert_eq!(none, Vec::<u8>::new());
}

/// RFC 7854 §4.3, §4.5.
#[test]
fn a_bmp_session_begins_and_ends() {
    let m = written(|o| initiation(o, "bgpfc", "r1"));
    let tlvs = [&[0, 1, 0, 5][..], b"bgpfc", &[0, 2, 0, 2], b"r1"].concat();
    assert_eq!(m, whole(4, &[&tlvs]));
    let said = vec![(1, "bgpfc".to_owned()), (2, "r1".to_owned())];
    assert_eq!(read(&m), Message::Initiation(said));
    for (reason, code) in [
        (Termination::Closed, 0),
        (Termination::Unspecified, 1),
        (Termination::OutOfResources, 2),
        (Termination::Redundant, 3),
        (Termination::PermanentlyClosed, 4),
    ] {
        let m = written(|o| termination(o, reason));
        assert_eq!(m, whole(5, &[&[0, 1, 0, 2, 0, code]]));
        assert_eq!(read(&m), Message::Termination(code.into()));
    }
}

/// The length of a TLV has 16 bits, and a character is not cut in two.
#[test]
fn a_long_text_is_cut() {
    let long = "é".repeat(40_000);
    let m = written(|o| initiation(o, &long, ""));
    let Message::Initiation(said) = read(&m) else {
        panic!()
    };
    assert_eq!(said[0].1.len(), 65_534);
}

#[test]
fn messages_are_read_from_a_stream() {
    let mut stream = written(|o| initiation(o, "a", "b"));
    let first = stream.len();
    termination(&mut stream, Termination::Closed);
    for cut in 0..first {
        assert_eq!(parse(&stream[..cut]), Ok(None));
    }
    assert_eq!(parse(&stream).unwrap().unwrap().1, first);
    assert_eq!(read(&stream[first..]), Message::Termination(0));
    assert_eq!(parse(&[2, 0, 0, 0, 6, 4]), Err(BmpError::Version(2)));
    assert_eq!(parse(&[3, 0, 0, 0, 5, 4]), Err(BmpError::Length(5)));
    // RFC 7854 §4.1: "MUST ignore unrecognized message types".
    assert_eq!(read(&[3, 0, 0, 0, 7, 9, 1]), Message::Other(9));
}

proptest! {
    // Under Miri there is no directory to keep failures in.
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        cases: if cfg!(miri) { 16 } else { 1024 },
        ..ProptestConfig::default()
    })]

    #[test]
    fn no_message_makes_the_reader_panic(
        kind in 0u8..8,
        body in proptest::collection::vec(any::<u8>(), 0..200),
    ) {
        let m = whole(kind, &[&body]);
        if let Ok(Some((_, len))) = parse(&m) {
            prop_assert_eq!(len, m.len());
        }
    }
}
