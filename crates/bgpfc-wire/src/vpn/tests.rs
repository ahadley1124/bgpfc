//! NLRI laid out as in the figures of RFC 8277 §2.2 and §2.4, RFC 4364 §4,
//! RFC 4684 §4 and RFC 9830 §2.1.

use super::*;
use crate::mp::{MpReach, NextHop};
use crate::nlri::Codec;

const LABELED_V4: Codec = Codec::Labeled {
    v6: false,
    vpn: false,
};
const VPN_V4: Codec = Codec::Labeled {
    v6: false,
    vpn: true,
};
const VPN_V6: Codec = Codec::Labeled {
    v6: true,
    vpn: true,
};

/// The one NLRI in `wire`, which encodes to the same octets.
fn one(codec: Codec, wire: &[u8]) -> Nlri {
    let (objects, _) = codec.decode(wire, false, false).unwrap();
    let mut again = Vec::new();
    codec.encode(&objects.all, &[], &mut again);
    assert_eq!(again, wire);
    assert_eq!(objects.all.len(), 1);
    let nlri = objects.all[0].clone();
    assert!(wire.len() <= codec.wire_len(&nlri.key, nlri.rest.len()));
    nlri
}

#[test]
fn a_label_is_no_part_of_the_destination() {
    // Label 100, bottom of stack; 192.0.2.0/24.
    let nlri = one(LABELED_V4, &[48, 0x00, 0x06, 0x41, 192, 0, 2]);
    assert_eq!(LABELED_V4.show(&nlri.key).to_string(), "192.0.2.0/24");
    assert_eq!(LABELED_V4.details(&nlri), "label 100");
    // The bottom-of-stack and reserved bits are ignored, and set right again;
    // so are bits past the prefix.
    let odd = [47, 0x00, 0x06, 0x4e, 192, 0, 3];
    let (objects, _) = LABELED_V4.decode(&odd, false, false).unwrap();
    assert_eq!(objects.all[0].rest, nlri.rest);
    assert_eq!(*objects.all[0].key, [23, 192, 0, 2]);
    // §2.4: whatever a withdrawal has for a label.
    for label in [[0x80, 0, 0], [0, 0, 0], [0, 6, 0x41]] {
        let wire = [&[48][..], &label, &[192, 0, 2]].concat();
        let (objects, _) = LABELED_V4.decode(&wire, false, true).unwrap();
        assert_eq!(
            (&objects.all[0].key, objects.all[0].rest.len()),
            (&nlri.key, 0)
        );
        let mut again = Vec::new();
        LABELED_V4.encode(&objects.all, &[], &mut again);
        assert_eq!(again, [48, 0x80, 0, 0, 192, 0, 2]);
    }
    let prefix = "192.0.2.0/24".parse().unwrap();
    assert_eq!(labeled_key(None, prefix), nlri.key);
    assert_eq!(LABELED_V4.prefix(&nlri.key), Some(prefix));
}

#[test]
fn vpn_addresses_have_a_route_distinguisher() {
    // RFC 4364 §4.2: type 0, AS 65000, number 100.
    let wire = [
        112, 0x00, 0x06, 0x41, 0, 0, 0xfd, 0xe8, 0, 0, 0, 100, 192, 0, 2,
    ];
    let nlri = one(VPN_V4, &wire);
    assert_eq!(VPN_V4.show(&nlri.key).to_string(), "65000:100:192.0.2.0/24");
    let rd: RouteDistinguisher = "65000:100".parse().unwrap();
    let prefix = "192.0.2.0/24".parse().unwrap();
    assert_eq!(labeled_key(Some(rd), prefix), nlri.key);
    assert_eq!(
        labeled_parts(&nlri.key, Afi::Ipv4, true),
        Some((Some(rd), prefix))
    );
    let mut six = vec![120, 0x00, 0x06, 0x41, 0, 1, 192, 0, 2, 1, 0, 7];
    six.extend([0x20, 1, 0xd, 0xb8]);
    let nlri = one(VPN_V6, &six);
    assert_eq!(
        VPN_V6.show(&nlri.key).to_string(),
        "192.0.2.1:7:2001:db8::/32"
    );
}

#[test]
fn what_is_too_short_or_too_long_is_malformed() {
    for (codec, wire) in [
        // No room for a label, or a Route Distinguisher.
        (LABELED_V4, &[23, 0, 0, 0][..]),
        (VPN_V4, &[87, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        // A prefix of 33 bits, and one that is cut.
        (LABELED_V4, &[57, 0, 0, 1, 1, 2, 3, 4, 0]),
        (LABELED_V4, &[48, 0, 0, 1, 1, 2]),
        // RFC 4684 §4: "the minimum prefix length is 32 bits".
        (Codec::RouteTarget, &[31, 0, 0, 0, 0]),
        (
            Codec::RouteTarget,
            &[97, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ),
        // RFC 9830 §2.1: 96 bits.
        (Codec::SrPolicy { v6: false }, &[64, 0, 0, 0, 1, 0, 0, 0, 2]),
    ] {
        assert!(codec.decode(wire, false, false).is_err(), "{wire:?}");
    }
}

#[test]
fn next_hops_of_vpn_routes_have_a_route_distinguisher_of_zero() {
    let v6 = |global: &str, link_local: Option<&str>| NextHop::Ipv6 {
        global: global.parse().unwrap(),
        link_local: link_local.map(|a| a.parse().unwrap()),
    };
    for (family, next_hop, len) in [
        (
            crate::types::AddressFamily::IPV4_VPN,
            NextHop::Ipv4([192, 0, 2, 1].into()),
            12,
        ),
        (
            crate::types::AddressFamily::IPV6_VPN,
            v6("2001:db8::1", None),
            24,
        ),
        // RFC 4659 §3.2.1.1: the link-local one after another.
        (
            crate::types::AddressFamily::IPV6_VPN,
            v6("2001:db8::1", Some("fe80::1")),
            48,
        ),
        (
            crate::types::AddressFamily::IPV4_LABELED,
            NextHop::Ipv4([192, 0, 2, 1].into()),
            4,
        ),
        // RFC 4798 §2.
        (
            crate::types::AddressFamily::IPV6_LABELED,
            v6("::ffff:192.0.2.1", None),
            16,
        ),
    ] {
        let reach = MpReach {
            family,
            next_hop,
            nlri: Vec::new(),
            objects: crate::nlri::Objects::default(),
        };
        let mut wire = Vec::new();
        reach.encode(&mut wire);
        assert_eq!(wire[3], len, "{family}");
        if len >= 12 && family.safi.to_u8() == VPN {
            assert_eq!(wire[4..12], [0; 8]);
        }
        assert_eq!(MpReach::decode(&wire, false).unwrap(), reach);
    }
    // An IPv4 next hop does not lead to IPv6 (RFC 8277 §2 and the RFCs there).
    assert!(MpReach::decode(&[0, 2, 4, 4, 192, 0, 2, 1, 0], false).is_err());
    assert!(MpReach::decode(&[0, 1, 128, 4, 192, 0, 2, 1, 0], false).is_err());
}

#[test]
fn distinguishers_and_targets_are_written_as_they_are_read() {
    for text in ["65000:100", "192.0.2.1:7", "4200000000:9", "1:4294967295"] {
        let rd: RouteDistinguisher = text.parse().unwrap();
        let rt: RouteTarget = text.parse().unwrap();
        assert_eq!((rd.to_string(), rt.to_string()), (text.into(), text.into()));
        assert_eq!(RouteTarget::of(rt.0), Some(rt));
    }
    // RFC 4360 §4: type 0x00, sub-type 0x02.
    let rt: RouteTarget = "65000:100".parse().unwrap();
    assert_eq!(rt.0.0, [0, 2, 0xfd, 0xe8, 0, 0, 0, 100]);
    for bad in [
        "",
        "65000",
        "65000:",
        "4200000000:65536",
        "192.0.2.1:65536",
        "x:1",
    ] {
        assert!(bad.parse::<RouteDistinguisher>().is_err(), "{bad}");
    }
    assert_eq!(
        RouteTarget::of(ExtendedCommunity([0, 3, 0, 0, 0, 0, 0, 1])),
        None
    );
}

#[test]
fn a_membership_is_a_prefix_of_targets() {
    let codec = Codec::RouteTarget;
    let target: RouteTarget = "65000:100".parse().unwrap();
    let other: RouteTarget = "65000:101".parse().unwrap();
    let elsewhere: RouteTarget = "65001:100".parse().unwrap();
    let whole = target_key(65_000, target);
    assert_eq!(one(codec, &whole).key, whole);
    let mut same_as = whole.to_vec();
    // The target up to the AS: 32 + 32 bits.
    same_as.truncate(9);
    same_as[0] = 64;
    let same_as = one(codec, &same_as).key;
    let origin = one(codec, &[32, 0, 0, 0xfd, 0xe8]).key;
    let default = one(codec, &[0]).key;
    for (key, members, text) in [
        (
            &whole,
            [true, false, false],
            "origin-as 65000 target 65000:100",
        ),
        (
            &same_as,
            [true, true, false],
            "origin-as 65000 target as2:2:65000:0/32",
        ),
        (&origin, [true, true, true], "origin-as 65000"),
        (&default, [true, true, true], "default"),
    ] {
        let has = [target, other, elsewhere].map(|t| is_member(key, t.0));
        assert_eq!(has, members, "{text}");
        assert_eq!(codec.show(key).to_string(), text);
    }
}

#[test]
fn sr_policies_are_named_by_color_and_endpoint() {
    let nlri = one(
        Codec::SrPolicy { v6: false },
        &[96, 0, 0, 0, 1, 0, 0, 0, 100, 192, 0, 2, 9],
    );
    assert_eq!(
        Codec::SrPolicy { v6: false }.show(&nlri.key).to_string(),
        "color 100 endpoint 192.0.2.9 distinguisher 1"
    );
}
