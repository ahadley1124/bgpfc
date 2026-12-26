//! AS confederations (RFC 5065): what a route's path becomes within and
//! outside of one, loops, and route selection.

use bgpfc_wire::as_path::{AsPathSegment, SegmentType};
use bgpfc_wire::community::ExtendedCommunity;

use super::*;
use crate::Ases;

const US: Ases = Ases {
    member: Asn(65_001),
    outside: Asn(64_500),
};

fn seq(asns: &[u32]) -> AsPathSegment {
    segment(SegmentType::Sequence, asns)
}

fn confed(asns: &[u32]) -> AsPathSegment {
    segment(SegmentType::ConfedSequence, asns)
}

fn segment(kind: SegmentType, asns: &[u32]) -> AsPathSegment {
    AsPathSegment {
        kind,
        asns: asns.iter().map(|a| Asn(*a)).collect(),
    }
}

/// A peer in our Member-AS (`n` 1 and 2), in another (3 and 4), or outside.
fn peer(n: u8) -> PeerInfo {
    let (asn, kind) = match n {
        1 | 2 => (US.member.0, PeerKind::Internal),
        3 | 4 => (65_000 + u32::from(n), PeerKind::Confederation),
        _ => (64_500 + u32::from(n), PeerKind::External),
    };
    let mut info = super::peer(&format!("10.0.0.{n}"), asn, u32::from(n));
    info.kind = kind;
    info.advertisement_interval = Duration::ZERO;
    info
}

fn rib(peers: &[u8]) -> Rib {
    let mut rib = Rib::new(US);
    for n in peers {
        outputs(|o| rib.peer_up(peer(*n), now(), o));
    }
    rib
}

fn route(n: u8, path: &[AsPathSegment]) -> PathAttrs {
    let mut a = attrs(&[], &format!("10.0.0.{n}"));
    a.as_path = AsPath::from_segments(path);
    a
}

const NET: &str = "203.0.113.0/24";

/// What `to` is sent of a route `a` from peer `n`.
fn sent(from: u8, a: &PathAttrs, to: u8) -> Option<PathAttrs> {
    let mut rib = rib(&[from, to]);
    let from = peer(from).addr;
    let out = outputs(|o| rib.update(from, &announce(&[NET], a), now(), o));
    let to = peer(to);
    let messages: Vec<Vec<u8>> = (sends(&out, to.addr).into_iter().flatten().cloned()).collect();
    // `decode_sent` is for peers outside.
    let ctx = DecodeContext {
        local_pref: bgpfc_wire::update::ExternalLocalPref::Discarded,
        signed_paths: bgpfc_wire::bgpsec::SignedFamilies::NONE,
        next_hops: bgpfc_wire::update::NextHops::Global,
        four_octet_as: true,
        peer: to.kind,
        confederation: if to.kind == PeerKind::External {
            bgpfc_wire::update::Confederation::Outside
        } else {
            bgpfc_wire::update::Confederation::Member
        },
        allow_as_set: false,
        extended_next_hop: false,
        add_path: bgpfc_wire::update::AddPathFamilies::NONE,
    };
    let m = messages.first()?;
    let d = UpdateMessage::decode(&m[19..], &ctx).unwrap();
    assert_eq!(d.treated_as_withdraw, None);
    let next_hop = NextHop::Ipv4(d.message.next_hop().unwrap());
    Some(PathAttrs::from_update(&d.message, next_hop))
}

#[test]
fn the_path_within_and_outside() {
    // RFC 5065 §4.1: a) unchanged in our Member-AS, b) with our Member-AS
    // Number in a leading AS_CONFED_SEQUENCE to another, c) with the
    // identifier alone, and no confederation segment, outside.
    let outside = [seq(&[64_510, 64_511])];
    let through = [confed(&[65_003, 65_009]), seq(&[64_511])];
    let inside = [confed(&[65_003])];
    for (from, path, to, want) in [
        (10, &outside[..], 1, outside.to_vec()),
        (10, &outside, 3, vec![confed(&[65_001]), outside[0].clone()]),
        (10, &outside, 9, vec![seq(&[64_500, 64_510, 64_511])]),
        (3, &through, 1, through.to_vec()),
        (
            3,
            &through,
            4,
            vec![confed(&[65_001, 65_003, 65_009]), seq(&[64_511])],
        ),
        (3, &through, 9, vec![seq(&[64_500, 64_511])]),
        (3, &inside, 9, vec![seq(&[64_500])]),
        // Learned within the Member-AS: to the others, but not back to it.
        (1, &[], 3, vec![confed(&[65_001])]),
        (1, &[], 9, vec![seq(&[64_500])]),
    ] {
        let mut a = route(from, path);
        a.med = Some(7);
        a.local_pref = (from != 10).then_some(200);
        let got = sent(from, &a, to).unwrap();
        assert_eq!(got.as_path, AsPath::from_segments(&want), "{from} to {to}");
        // §5.1, §5.2: next hop, MED and LOCAL_PREF go with it, but not
        // outside.
        if to == 9 {
            assert_eq!((got.med, got.local_pref), (None, None));
            assert_eq!(got.next_hop, NextHop::Ipv4("10.0.0.254".parse().unwrap()));
        } else {
            assert_eq!(got.med, Some(7));
            assert_eq!(got.local_pref, Some(if from == 10 { 100 } else { 200 }));
            assert_eq!(got.next_hop, a.next_hop);
        }
    }
    assert_eq!(sent(1, &route(1, &[]), 2), None);
}

#[test]
fn communities_and_reflection_end_at_their_boundaries() {
    // RFC 1997: NO_EXPORT is for the confederation, NO_EXPORT_SUBCONFED for
    // the Member-AS.
    for (community, another, outside) in [
        (Community::NO_EXPORT, true, false),
        (Community::NO_EXPORT_SUBCONFED, false, false),
        (Community::NO_ADVERTISE, false, false),
        (Community::BLACKHOLE, true, true),
    ] {
        let mut a = route(1, &[]);
        a.communities = vec![community].into();
        assert_eq!(sent(1, &a, 3).is_some(), another, "{community}");
        assert_eq!(sent(1, &a, 9).is_some(), outside, "{community}");
    }
    // RFC 4360 §6: a non-transitive one "SHOULD NOT be removed when
    // advertising the route across the BGP Confederation boundary".
    let mut a = route(1, &[]);
    a.ext_communities = vec![ExtendedCommunity([0x40, 2, 0, 1, 0, 0, 0, 1])].into();
    assert_eq!(sent(1, &a, 3).unwrap().ext_communities, a.ext_communities);
    assert_eq!(sent(1, &a, 9).unwrap().ext_communities.len(), 0);
}

#[test]
fn loops_are_found_by_both_numbers() {
    // §4: our identifier anywhere, our Member-AS Number in a confederation
    // segment. Outside, it is somebody else's private AS.
    for (from, path, taken) in [
        (3, vec![confed(&[65_003, 65_001])], false),
        (3, vec![confed(&[65_003]), seq(&[64_511, 64_500])], false),
        (3, vec![confed(&[65_003]), seq(&[64_511, 65_001])], true),
        (10, vec![seq(&[64_510, 64_500])], false),
        (10, vec![seq(&[64_510, 65_001])], true),
        // Not the neighbor's.
        (3, vec![confed(&[65_004, 65_003])], false),
    ] {
        let mut rib = rib(&[from]);
        let a = route(from, &path);
        outputs(|o| rib.update(peer(from).addr, &announce(&[NET], &a), now(), o));
        assert_eq!(rib.routes_held() == 1, taken, "{path:?}");
    }
}

#[test]
fn another_member_as_counts_as_our_own_in_route_selection() {
    let best = |routes: &[(u8, PathAttrs)]| {
        let peers: Vec<u8> = routes.iter().map(|(n, _)| *n).collect();
        let mut rib = rib(&peers);
        for (n, a) in routes {
            outputs(|o| rib.update(peer(*n).addr, &announce(&[NET], a), now(), o));
        }
        rib.loc_rib(V4).next().unwrap().1.peer
    };
    let with = |n: u8, path: &[AsPathSegment], med: Option<u32>| {
        let mut a = route(n, path);
        a.med = med;
        a.local_pref = (n < 5).then_some(100);
        (n, a)
    };
    // §5.3 3), 4): the Member-ASes do not count in the length, and a route
    // from another one is internal.
    let member = with(3, &[confed(&[65_003, 65_009]), seq(&[64_511])], None);
    let external = with(10, &[seq(&[64_510])], None);
    let longer = with(10, &[seq(&[64_510, 64_511])], None);
    assert_eq!(best(&[member.clone(), external]), peer(10).addr);
    assert_eq!(best(&[member, longer]), peer(3).addr);
    // §5.2: MED between routes with the same first AS outside, §5.3 1) and
    // between those that begin in the confederation, which the first alone
    // would lose by its router ID.
    for path in [vec![seq(&[64_511])], vec![]] {
        let through = |n: u8, med| {
            let path = [&[confed(&[65_000 + u32::from(n)])], &path[..]].concat();
            with(n, &path, Some(med))
        };
        assert_eq!(best(&[through(3, 9), through(4, 1)]), peer(4).addr);
        assert_eq!(best(&[through(3, 1), through(4, 9)]), peer(3).addr);
        // And one of our own Member-AS.
        assert_eq!(
            best(&[with(1, &path, Some(9)), through(4, 1)]),
            peer(4).addr
        );
    }
}
