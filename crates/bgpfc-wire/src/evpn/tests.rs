//! Routes laid out as in the figures of RFC 7432 §7 and RFC 9136 §3.1.

use super::*;
use crate::nlri::Codec;

const RD: [u8; 8] = [0, 0, 0xfd, 0xe8, 0, 0, 0, 1];
const ESI: [u8; 10] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
const MAC: [u8; 6] = [2, 0, 0, 0, 0, 0x0a];

fn wire(kind: u8, parts: &[&[u8]]) -> Vec<u8> {
    let value = parts.concat();
    [&[kind, u8::try_from(value.len()).unwrap()][..], &value].concat()
}

/// The text of the one route in `wire`, which encodes to the same octets, and of
/// what else it says.
fn read(wire: &[u8]) -> (String, String) {
    let (objects, _) = Codec::Evpn.decode(wire, false, false).unwrap();
    let mut again = Vec::new();
    Codec::Evpn.encode(&objects.all, &[], &mut again);
    assert_eq!(again, wire);
    let nlri = &objects.all[0];
    let (rd, what) = route(&nlri.key).unwrap();
    assert_eq!(key(rd, &what), nlri.key);
    assert!(wire.len() <= Codec::Evpn.wire_len(&nlri.key, nlri.rest.len()));
    (
        Codec::Evpn.show(&nlri.key).to_string(),
        Codec::Evpn.details(nlri),
    )
}

#[test]
fn the_five_types() {
    let tag = [0, 0, 0, 0];
    // VNI 100, which is label 6 to who takes it for one.
    let vni = [0, 0, 100];
    for (route, text, details) in [
        (
            wire(1, &[&RD, &ESI, &[0xff; 4], &vni]),
            "65000:1 segment-ad 00:01:02:03:04:05:06:07:08:09 tag 4294967295",
            "label 6 vni 100",
        ),
        (
            wire(2, &[&RD, &[0; 10], &tag, &[48], &MAC, &[0], &vni]),
            "65000:1 mac 02:00:00:00:00:0a",
            "label 6 vni 100",
        ),
        (
            wire(
                2,
                &[
                    &RD,
                    &ESI,
                    &tag,
                    &[48],
                    &MAC,
                    &[32, 192, 0, 2, 7],
                    &vni,
                    &[0, 6, 0x41],
                ],
            ),
            "65000:1 mac 02:00:00:00:00:0a ip 192.0.2.7",
            "segment 00:01:02:03:04:05:06:07:08:09 label 6 vni 100 label 100 vni 1601",
        ),
        (
            wire(3, &[&RD, &tag, &[32, 192, 0, 2, 1]]),
            "65000:1 multicast 192.0.2.1",
            "",
        ),
        (
            wire(4, &[&RD, &ESI, &[32, 192, 0, 2, 1]]),
            "65000:1 segment 00:01:02:03:04:05:06:07:08:09 router 192.0.2.1",
            "",
        ),
        (
            wire(
                5,
                &[
                    &RD,
                    &[0; 10],
                    &tag,
                    &[24, 198, 51, 100, 0],
                    &[192, 0, 2, 3],
                    &vni,
                ],
            ),
            "65000:1 prefix 198.51.100.0/24",
            "gateway 192.0.2.3 label 6 vni 100",
        ),
        (
            wire(5, &[&RD, &[0; 10], &tag, &[0], &[0; 16], &[0; 16], &vni]),
            "65000:1 prefix ::/0",
            "label 6 vni 100",
        ),
    ] {
        assert_eq!(read(&route), (text.to_owned(), details.to_owned()));
    }
}

#[test]
fn the_label_and_segment_are_no_part_of_the_destination() {
    let route =
        |esi: &[u8], label: u8| wire(2, &[&RD, esi, &[0; 4], &[48], &MAC, &[0], &[0, 0, label]]);
    let key = |wire: &[u8], withdrawn| {
        let (objects, _) = Codec::Evpn.decode(wire, false, withdrawn).unwrap();
        objects.all[0].clone()
    };
    let (a, b) = (key(&route(&ESI, 1), false), key(&route(&[0; 10], 2), false));
    assert_eq!(a.key, b.key);
    assert_ne!(a.rest, b.rest);
    // Nor do they mean anything in a withdrawal, which we send with zeros.
    let gone = key(&route(&ESI, 1), true);
    assert_eq!((&gone.key, gone.rest.len()), (&a.key, 0));
    let mut again = Vec::new();
    Codec::Evpn.encode(&[gone], &[], &mut again);
    assert_eq!(again, route(&[0; 10], 0));
}

#[test]
fn routes_of_other_types_and_lengths_are_passed_over() {
    let good = wire(3, &[&RD, &[0; 4], &[32, 192, 0, 2, 1]]);
    for bad in [
        // A type that is not known (RFC 7606 §5.4).
        wire(9, &[&[1, 2, 3]]),
        // A MAC address of 47 bits, an IP address of 33, a missing router, one
        // octet too many, a prefix of 33 bits.
        wire(2, &[&RD, &ESI, &[0; 4], &[47], &MAC, &[0], &[0; 3]]),
        wire(
            2,
            &[
                &RD,
                &ESI,
                &[0; 4],
                &[48],
                &MAC,
                &[33, 0, 0, 0, 0, 0],
                &[0; 3],
            ],
        ),
        wire(3, &[&RD, &[0; 4], &[0]]),
        wire(1, &[&RD, &ESI, &[0; 4], &[0; 4]]),
        wire(5, &[&RD, &ESI, &[0; 4], &[33], &[0; 11]]),
    ] {
        let (objects, _) = Codec::Evpn
            .decode(&[bad, good.clone()].concat(), false, false)
            .unwrap();
        assert_eq!((objects.all.len(), objects.discarded), (1, 1));
    }
    assert!(Codec::Evpn.decode(&good[..9], false, false).is_err());
}

#[test]
fn a_prefix_needs_a_label_or_something_in_its_place() {
    // RFC 9136 §3.1.
    let nlri = |esi: &[u8], gateway: &[u8], label: &[u8]| {
        let wire = wire(
            5,
            &[&RD, esi, &[0; 4], &[24, 198, 51, 100, 0], gateway, label],
        );
        let (objects, _) = Codec::Evpn.decode(&wire, false, false).unwrap();
        objects.all[0].clone()
    };
    let none = [0; 10];
    let gateway = [192, 0, 2, 1];
    assert!(is_unusable_prefix(&nlri(&none, &[0; 4], &[0; 3]), None));
    assert!(!is_unusable_prefix(&nlri(&none, &[0; 4], &[0, 0, 1]), None));
    assert!(!is_unusable_prefix(&nlri(&none, &gateway, &[0; 3]), None));
    assert!(!is_unusable_prefix(&nlri(&ESI, &[0; 4], &[0; 3]), None));
    // §3.2: not both of these, and the MAC address of a router is one of a host.
    assert!(is_unusable_prefix(&nlri(&ESI, &gateway, &[0, 0, 1]), None));
    let by_router = |mac| is_unusable_prefix(&nlri(&none, &[0; 4], &[0; 3]), Some(mac));
    assert!(!by_router([2, 0, 0, 0, 0, 1]));
    assert!(by_router([0; 6]) && by_router([0xff; 6]) && by_router([1, 0, 0x5e, 0, 0, 1]));
}

#[test]
fn a_label_takes_the_place_of_those_there_are() {
    let mac = Route::Mac {
        tag: 0,
        mac: MAC,
        ip: None,
    };
    let of = |route: &Route| key(RouteDistinguisher(RD), route);
    let own = of(&mac);
    let with = |segment: [u8; 10]| [&segment[..], &[0, 1, 244]].concat();
    // One of our own is on no segment.
    assert_eq!(*with_label(&own, &[], 500), with([0; 10]));
    // The second label goes, and the segment stays.
    let rest = [&ESI[..], &[0, 0, 7, 0, 0, 8]].concat();
    assert_eq!(*with_label(&own, &rest, 500), with(ESI));
    let ad = of(&Route::EthernetAd {
        segment: Segment(ESI),
        tag: 0,
    });
    assert_eq!(*with_label(&ad, &[0, 0, 7], 500), [0, 1, 244]);
    // These have no label, or one that is not for this.
    let router = "192.0.2.1".parse().unwrap();
    let multicast = of(&Route::Multicast { tag: 0, router });
    assert_eq!(*with_label(&multicast, &[], 500), [0; 0]);
    let prefix = of(&Route::Prefix {
        tag: 0,
        prefix: "10.0.0.0/8".parse().unwrap(),
    });
    let rest = [7; 17];
    assert_eq!(*with_label(&prefix, &rest, 500), rest);
}
