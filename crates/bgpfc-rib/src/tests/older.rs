//! `prefer-older`: RFC 5004.

use super::*;
use crate::peer::AmongEquals;

const NET: &str = "192.0.2.0/24";

/// An external neighbor of an AS of its own, whose routes are to stay where nothing else decides.
fn older(n: u32) -> PeerInfo {
    let mut info = peer(&format!("10.0.0.{n}"), 65_000 + n, n);
    info.options.compares.among_equals = AmongEquals::Older;
    info
}

/// Have `from` send its route with a MED, and say whose is used.
fn sends(rib: &mut Rib, from: &PeerInfo, med: u32) -> IpAddr {
    let with = attrs(&[from.remote_as.0], &from.addr.to_string());
    let med = Some(med).filter(|m| *m > 0);
    let update = announce(&[NET], &PathAttrs { med, ..with });
    outputs(|o| rib.update(from.addr, &update, now(), o));
    used(rib)
}

fn used(rib: &Rib) -> IpAddr {
    rib.loc_rib(V4).next().unwrap().1.peer
}

fn rib(peers: &[&PeerInfo]) -> Rib {
    let mut rib = Rib::new(LOCAL_AS);
    for info in peers {
        outputs(|o| rib.peer_up((*info).clone(), now(), o));
    }
    rib
}

#[test]
fn a_route_that_is_used_gives_way_to_a_better_one_alone() {
    let (a, b, c) = (older(1), older(2), older(3));
    let mut r = rib(&[&a, &b, &c]);
    assert_eq!(sends(&mut r, &c, 0), c.addr);
    // RFC 5004 §3: "the existing best path (Path A) be kept".
    assert_eq!(sends(&mut r, &a, 0), c.addr);
    assert_eq!(sends(&mut r, &b, 0), c.addr);
    // Also where all are looked at again.
    outputs(|o| r.update(b.addr, &withdraw(&[NET]), now(), o));
    assert_eq!(used(&r), c.addr);
    // A MED has all looked at together: those of different ASes do not count.
    assert_eq!(sends(&mut r, &a, 7), c.addr);
    // One with a shorter path is better.
    let long = announce(&[NET], &attrs(&[65_003, 7], "10.0.0.3"));
    outputs(|o| r.update(c.addr, &long, now(), o));
    assert_eq!(used(&r), a.addr);
    // The one that is used goes.
    outputs(|o| r.peer_down(a.addr, now(), o));
    assert_eq!(used(&r), c.addr);
}

#[test]
fn the_lowest_identifier_wins_where_nobody_asked_for_the_older_one() {
    let plain = |n: u32| peer(&format!("10.0.0.{n}"), 65_000 + n, n);
    let (a, b) = (plain(1), plain(2));
    let mut r = rib(&[&a, &b]);
    assert_eq!(sends(&mut r, &b, 0), b.addr);
    assert_eq!(sends(&mut r, &a, 0), a.addr);
    // One of the two is enough, as in BIRD.
    let b = older(2);
    let mut r = rib(&[&a, &b]);
    assert_eq!(sends(&mut r, &b, 0), b.addr);
    assert_eq!(sends(&mut r, &a, 0), b.addr);
}

#[test]
fn neither_internal_routes_nor_those_of_one_router_stay() {
    // RFC 5004 §3: "SHOULD NOT be applied when both paths are from peers with an identical BGP
    // identifier".
    let (mut a, b) = (older(1), older(2));
    a.router_id = b.router_id;
    let mut r = rib(&[&a, &b]);
    assert_eq!(sends(&mut r, &b, 0), b.addr);
    assert_eq!(sends(&mut r, &a, 0), a.addr, "by the lower address");
    let inside = |n: u32| {
        let mut info = peer(&format!("10.0.0.{n}"), LOCAL_AS.0, n);
        info.options.compares.among_equals = AmongEquals::Older;
        info
    };
    let (a, b) = (inside(1), inside(2));
    let mut r = rib(&[&a, &b]);
    for info in [&b, &a] {
        let update = announce(&[NET], &attrs(&[65_009], &info.addr.to_string()));
        outputs(|o| r.update(info.addr, &update, now(), o));
    }
    assert_eq!(used(&r), a.addr);
}
