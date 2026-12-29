//! Several routes in use at once: which are level with the best, how many
//! count, the hops and weights the FIB gets, and that nothing but the FIB
//! notices.

use bgpfc_wire::community::ExtendedCommunity;
use bgpfc_wire::types::PathId;
use std::assert_matches;

use super::add_path::{add_path_peer, announce_paths};
use super::nexthop::{connected, table};
use super::*;
use crate::Multipath;
use crate::multipath::{MAX_WEIGHT, link_bandwidth};

const FOUR: Multipath = Multipath {
    external: 4,
    internal: 4,
    relax: false,
};

/// A RIB that uses `multipath`, with `peers` up.
fn rib_with(multipath: Multipath, peers: &[&PeerInfo]) -> Rib {
    let mut rib = Rib::new(LOCAL_AS);
    rib.set_multipath(multipath, &mut Vec::new());
    for info in peers {
        outputs(|o| rib.peer_up((*info).clone(), now(), o));
    }
    rib
}

/// Announce 192.0.2.0/24 from `from`, and what the FIB is told.
fn say(rib: &mut Rib, from: &PeerInfo, a: &PathAttrs) -> Vec<FibChange> {
    let out = outputs(|o| rib.update(from.addr, &announce(&["192.0.2.0/24"], a), now(), o));
    rib.check_multipath();
    fib(&out)
}

/// The FIB's hops for 192.0.2.0/24: the last octet of each gateway, with
/// its weight.
fn hops(rib: &Rib) -> Vec<(u8, u16)> {
    let last = |a: IpAddr| match a {
        IpAddr::V4(a) => a.octets()[3],
        IpAddr::V6(a) => a.octets()[15],
    };
    match rib.fib_routes().next() {
        None => Vec::new(),
        Some((_, Hops::One(h))) => vec![(last(h.gateway), 1)],
        Some((_, Hops::Several(hops))) => hops
            .iter()
            .map(|w| (last(w.hop.gateway), w.weight))
            .collect(),
    }
}

/// `n` external peers of AS 65001, `10.0.0.1` on.
fn same_as(n: u32) -> Vec<PeerInfo> {
    (1..=n)
        .map(|i| peer(&format!("10.0.0.{i}"), 65_001, i))
        .collect()
}

#[test]
fn only_what_is_level_through_the_interior_cost_shares() {
    // RFC 4271 §9.1.2.2: a) to e) are preferences, f) and g) tie-breaks.
    let peers = same_as(2);
    let base = attrs(&[65_001, 7], "10.0.0.2");
    let of = |change: fn(&mut PathAttrs)| {
        let mut a = base.clone();
        change(&mut a);
        a
    };
    for (why, other, shares) in [
        ("level", of(|_| {}), true),
        ("AS path", attrs(&[65_001, 7, 8], "10.0.0.2"), false),
        (
            "another path as long",
            attrs(&[65_001, 9], "10.0.0.2"),
            true,
        ),
        ("origin", of(|a| a.origin = Origin::Incomplete), false),
        ("MED", of(|a| a.med = Some(1)), false),
        (
            "communities",
            of(|a| a.communities = [Community::new(1, 2)].into()),
            true,
        ),
    ] {
        let mut rib = rib_with(FOUR, &[&peers[0], &peers[1]]);
        say(&mut rib, &peers[0], &attrs(&[65_001, 7], "10.0.0.1"));
        say(&mut rib, &peers[1], &other);
        let expected: &[(u8, u16)] = if shares { &[(1, 1), (2, 1)] } else { &[(1, 1)] };
        assert_eq!(hops(&rib), expected, "{why}");
        let shared: Vec<bool> = rib
            .routes(V4, p("192.0.2.0/24"))
            .iter()
            .map(|r| r.shared)
            .collect();
        assert_eq!(shared, [shares, shares], "{why}");
    }
}

#[test]
fn an_external_route_never_shares_with_an_internal_one() {
    // §9.1.2.2 d): external before internal.
    let (e, i) = (peer("10.0.0.1", 65_001, 1), peer("10.0.0.2", 65_000, 2));
    let mut rib = rib_with(FOUR, &[&e, &i]);
    say(&mut rib, &e, &attrs(&[65_001], "10.0.0.1"));
    say(&mut rib, &i, &attrs(&[65_001], "10.0.0.2"));
    assert_eq!(hops(&rib), [(1, 1)]);
}

#[test]
fn neighboring_ases_share_only_when_relaxed() {
    let (a, b) = (peer("10.0.0.1", 65_001, 1), peer("10.0.0.2", 65_002, 2));
    for relax in [false, true] {
        let mut rib = rib_with(Multipath { relax, ..FOUR }, &[&a, &b]);
        say(&mut rib, &a, &attrs(&[65_001, 7], "10.0.0.1"));
        say(&mut rib, &b, &attrs(&[65_002, 7], "10.0.0.2"));
        let expected: &[(u8, u16)] = if relax { &[(1, 1), (2, 1)] } else { &[(1, 1)] };
        assert_eq!(hops(&rib), expected);
    }
}

#[test]
fn the_limit_keeps_the_first_by_tie_break_and_counts_next_hops() {
    let peers = same_as(4);
    let refs: Vec<&PeerInfo> = peers.iter().collect();
    let mut rib = rib_with(
        Multipath {
            external: 2,
            ..FOUR
        },
        &refs,
    );
    // The last first: the set does not depend on the order.
    for info in peers.iter().rev() {
        say(&mut rib, info, &attrs(&[65_001], &info.addr.to_string()));
    }
    assert_eq!(hops(&rib), [(1, 1), (2, 1)]);
    // Peer 2 names peer 1's next hop: one way, not two, so peer 3's
    // counts.
    say(&mut rib, &peers[1], &attrs(&[65_001], "10.0.0.1"));
    assert_eq!(hops(&rib), [(1, 1), (3, 1)]);
    // Internal routes have a limit of their own.
    let internal: Vec<PeerInfo> = (1..=3)
        .map(|i| peer(&format!("10.0.0.{i}"), 65_000, i))
        .collect();
    let refs: Vec<&PeerInfo> = internal.iter().collect();
    let mut rib = rib_with(
        Multipath {
            internal: 1,
            ..FOUR
        },
        &refs,
    );
    for info in &internal {
        say(&mut rib, info, &attrs(&[7], &info.addr.to_string()));
    }
    assert_eq!(hops(&rib), [(1, 1)]);
}

#[test]
fn a_route_that_joins_or_leaves_changes_the_fib_alone() {
    let peers = same_as(2);
    let watcher = peer("10.0.0.9", 65_009, 9);
    let mut rib = rib_with(FOUR, &[&peers[0], &peers[1], &watcher]);
    say(&mut rib, &peers[0], &attrs(&[65_001], "10.0.0.1"));
    // The second joins: the FIB gets both, and no peer hears of it.
    let u = announce(&["192.0.2.0/24"], &attrs(&[65_001], "10.0.0.2"));
    let out = outputs(|o| rib.update(peers[1].addr, &u, now(), o));
    let both = rib.fib_routes().next().unwrap().1;
    assert_matches!(&both, Hops::Several(h) if h.len() == 2);
    assert_eq!(
        out,
        [Output::Fib(FibChange {
            family: V4,
            prefix: p("192.0.2.0/24"),
            next_hop: Some(both.clone()),
            previous: Some(gw("10.0.0.1")),
        })]
    );
    // The best leaves: the FIB goes from both to the other.
    let out = outputs(|o| rib.update(peers[0].addr, &withdraw(&["192.0.2.0/24"]), now(), o));
    assert_eq!(
        fib(&out),
        [FibChange {
            family: V4,
            prefix: p("192.0.2.0/24"),
            next_hop: Some(gw("10.0.0.2")),
            previous: Some(both.clone()),
        }]
    );
    // Back, then its session ends.
    say(&mut rib, &peers[0], &attrs(&[65_001], "10.0.0.1"));
    assert_eq!(rib.fib_routes().next().unwrap().1, both);
    let out = outputs(|o| rib.peer_down(peers[0].addr, now(), o));
    assert_eq!(fib(&out)[0].previous, Some(both));
    assert_eq!(fib(&out)[0].next_hop, Some(gw("10.0.0.2")));
    rib.check_multipath();
}

#[test]
fn a_change_of_the_setting_reaches_the_fib_and_no_peer() {
    let peers = same_as(3);
    let watcher = peer("10.0.0.9", 65_009, 9);
    let mut rib = rib_with(
        Multipath::default(),
        &[&peers[0], &peers[1], &peers[2], &watcher],
    );
    assert!(!rib.multipath().enabled());
    for info in &peers {
        say(&mut rib, info, &attrs(&[65_001], &info.addr.to_string()));
    }
    assert_eq!(hops(&rib), [(1, 1)]);
    let mut out = Vec::new();
    assert_eq!(rib.set_multipath(FOUR, &mut out), 1);
    assert_matches!(&out[..], [Output::Fib(c)] if c.previous == Some(gw("10.0.0.1")));
    assert_eq!(hops(&rib), [(1, 1), (2, 1), (3, 1)]);
    // The same again: nothing.
    assert_eq!(rib.set_multipath(FOUR, &mut Vec::new()), 0);
    let mut out = Vec::new();
    assert_eq!(rib.set_multipath(Multipath::default(), &mut out), 1);
    assert_eq!(fib(&out)[0].next_hop, Some(gw("10.0.0.1")));
    rib.check_multipath();
}

/// `a` with Link Bandwidth communities of `values`, bytes a second.
fn with_bandwidth(mut a: PathAttrs, values: &[(u8, f32)]) -> PathAttrs {
    a.ext_communities = values
        .iter()
        .map(|(kind, v)| {
            let [b0, b1, b2, b3] = v.to_be_bytes();
            ExtendedCommunity([*kind, 0x04, 0xfd, 0xe9, b0, b1, b2, b3])
        })
        .collect();
    a.normalise();
    a
}

#[test]
fn the_bandwidth_of_a_route_is_the_lowest_valid_one() {
    let of = |values: &[(u8, f32)]| {
        link_bandwidth(&with_bandwidth(attrs(&[65_001], "10.0.0.1"), values).pack())
    };
    assert_eq!(of(&[]), None);
    // RFC 10005 §3.2: both types, whatever the session.
    assert_eq!(of(&[(0x40, 1.25e8)]), Some(1.25e8));
    assert_eq!(of(&[(0x00, 1.25e8)]), Some(1.25e8));
    // §4: the lowest, zero included, whichever its type.
    assert_eq!(of(&[(0x40, 1.25e8), (0x00, 1.25e9)]), Some(1.25e8));
    assert_eq!(of(&[(0x40, 0.0), (0x00, 1.25e9)]), Some(0.0));
    // §4: a negative one "SHALL be ignored"; nor is one no number.
    assert_eq!(of(&[(0x40, -1.0), (0x00, 5.0)]), Some(5.0));
    assert_eq!(of(&[(0x40, -1.0)]), None);
    assert_eq!(of(&[(0x40, f32::NAN), (0x00, f32::INFINITY)]), None);
    // Another sub-type: a route target.
    let mut a = attrs(&[65_001], "10.0.0.1");
    a.ext_communities = [ExtendedCommunity([0, 2, 0, 1, 0, 0, 0, 1])].into();
    assert_eq!(link_bandwidth(&a.pack()), None);
}

#[test]
fn weights_follow_the_bandwidths_if_every_route_has_one() {
    let peers = same_as(3);
    let refs: Vec<&PeerInfo> = peers.iter().collect();
    for (bandwidths, expected) in [
        // 10, 10 and 40 Gbit/s.
        ([Some(1.25e9), Some(1.25e9), Some(5e9)], [1, 1, 4]),
        ([Some(1.0), Some(1.0), Some(1.0)], [1, 1, 1]),
        // 1 to 3 is 85 to 256, the nearest.
        ([Some(1.0), Some(3.0), Some(3.0)], [85, 256, 256]),
        // Far apart: one still gets some.
        (
            [Some(1.0), Some(1e12), Some(1e12)],
            [1, MAX_WEIGHT, MAX_WEIGHT],
        ),
        // §4: "If any of the paths lack a valid Link Bandwidth Extended
        // Community, equal load-balancing SHOULD be used".
        ([Some(1.0), None, Some(4.0)], [1, 1, 1]),
        // §3.2: a mix of zero and non-zero is local policy; ours is equal.
        ([Some(1.0), Some(0.0), Some(4.0)], [1, 1, 1]),
        ([Some(0.0), Some(0.0), Some(0.0)], [1, 1, 1]),
    ] {
        let mut rib = rib_with(FOUR, &refs);
        for (info, b) in peers.iter().zip(bandwidths) {
            let a = attrs(&[65_001], &info.addr.to_string());
            let a = match b {
                Some(b) => with_bandwidth(a, &[(0x40, b)]),
                None => a,
            };
            say(&mut rib, info, &a);
        }
        let got: Vec<u16> = hops(&rib).iter().map(|(_, w)| *w).collect();
        assert_eq!(got, expected, "{bandwidths:?}");
    }
    // It is no input to route selection (§3.2): a wider route is no better.
    let mut rib = rib_with(Multipath::default(), &refs);
    say(&mut rib, &peers[0], &attrs(&[65_001], "10.0.0.1"));
    let wide = with_bandwidth(attrs(&[65_001], "10.0.0.2"), &[(0x40, 1e12)]);
    say(&mut rib, &peers[1], &wide);
    assert_eq!(hops(&rib), [(1, 1)]);
}

#[test]
fn next_hops_through_one_gateway_add_up() {
    // Two of three next hops resolve through 10.0.0.9: it carries the
    // share of both.
    let peers = same_as(3);
    let refs: Vec<&PeerInfo> = peers.iter().collect();
    let mut rib = Rib::new(LOCAL_AS);
    rib.set_multipath(FOUR, &mut Vec::new());
    let far = |prefix: &str| crate::nexthop::KernelRoute {
        is_shared: false,
        protocol: 4,
        prefix: p(prefix),
        metric: 20,
        via: crate::nexthop::Via::Unicast {
            gateway: Some(ip("10.0.0.9")),
            oif: 2,
            onlink: false,
            labels: bgpfc_wire::encap::Stack::default(),
        },
    };
    let routes = [connected("10.0.0.0/24", 2), far("172.16.0.0/24")];
    outputs(|o| rib.kernel(table(&routes), now(), o));
    for info in refs {
        outputs(|o| rib.peer_up(info.clone(), now(), o));
    }
    say(&mut rib, &peers[0], &attrs(&[65_001], "172.16.0.1"));
    assert_eq!(hops(&rib), [(9, 1)]);
    // The second through the same gateway changes nothing for the FIB.
    assert_eq!(
        say(&mut rib, &peers[1], &attrs(&[65_001], "172.16.0.2")),
        []
    );
    assert_eq!(hops(&rib), [(9, 1)]);
    say(&mut rib, &peers[2], &attrs(&[65_001], "10.0.0.3"));
    assert_eq!(hops(&rib), [(3, 1), (9, 2)]);
    // The route to them goes: the hop left has it all.
    let gone = crate::nexthop::KernelChange::Gone {
        prefix: p("172.16.0.0/24"),
        metric: 20,
    };
    let update = crate::nexthop::KernelUpdate::Changes(vec![gone]);
    let out = outputs(|o| rib.kernel(update, now(), o));
    assert_eq!(fib(&out).len(), 1);
    rib.check_multipath();
    assert_eq!(hops(&rib), [(3, 1)]);
}

#[test]
fn a_hop_of_one_that_is_not_the_best_moves_with_the_kernels_table() {
    let peers = same_as(2);
    let mut rib = Rib::new(LOCAL_AS);
    rib.set_multipath(FOUR, &mut Vec::new());
    let routes = [connected("10.0.0.0/30", 2), connected("10.0.1.0/24", 2)];
    outputs(|o| rib.kernel(table(&routes), now(), o));
    for info in &peers {
        outputs(|o| rib.peer_up(info.clone(), now(), o));
    }
    say(&mut rib, &peers[0], &attrs(&[65_001], "10.0.0.1"));
    say(&mut rib, &peers[1], &attrs(&[65_001], "10.0.1.2"));
    let change = crate::nexthop::KernelChange::Route(connected("10.0.1.0/24", 3));
    let update = crate::nexthop::KernelUpdate::Changes(vec![change]);
    let out = outputs(|o| rib.kernel(update, now(), o));
    rib.check_multipath();
    let changes = fib(&out);
    assert_eq!(changes.len(), 1, "{out:?}");
    let Some(Hops::Several(now)) = &changes[0].next_hop else {
        panic!("{changes:?}");
    };
    assert_eq!(
        now.iter().map(|w| w.hop.oif).collect::<Vec<_>>(),
        [Some(2), Some(3)]
    );
}

#[test]
fn the_paths_of_one_peer_share_too() {
    // RFC 7911: a route server sends several, each with its own next hop.
    let server = add_path_peer("10.0.0.1", 65_001, 1);
    let mut rib = rib_with(FOUR, &[&server]);
    for (id, next_hop) in [(7, "10.0.0.7"), (5, "10.0.0.5")] {
        let u = announce_paths(&[("192.0.2.0/24", id)], &attrs(&[65_001], next_hop));
        outputs(|o| rib.update(server.addr, &u, now(), o));
        rib.check_multipath();
    }
    assert_eq!(hops(&rib), [(5, 1), (7, 1)]);
    let ids: Vec<_> = rib
        .routes(V4, p("192.0.2.0/24"))
        .iter()
        .map(|r| (r.path_id, r.shared))
        .collect();
    assert_eq!(ids, [(Some(PathId(5)), true), (Some(PathId(7)), true)]);
}

/// Keeps the routes with one MED from the kernel.
struct NotWith(u32);

impl crate::Policies for NotWith {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> crate::Imported {
        crate::Verdict::Accept.into()
    }

    fn export(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> crate::Verdict {
        crate::Verdict::Accept
    }

    fn for_kernel(
        &self,
        _: IpAddr,
        _: AddressFamily,
        _: Prefix,
        attrs: &AttrSet,
        _: RovState,
    ) -> crate::ForKernel {
        if attrs.med() == Some(self.0) {
            crate::ForKernel::Nothing
        } else {
            crate::ForKernel::AsItIs
        }
    }

    fn filters_kernel(&self) -> bool {
        true
    }
}

#[test]
fn a_route_that_is_not_for_the_kernel_shares_nothing_there() {
    let relaxed = Multipath {
        relax: true,
        ..FOUR
    };
    // Of one neighboring AS each, so that the MEDs are not compared.
    let peers = [1, 2, 3].map(|n| peer(&format!("10.0.0.{n}"), 65_000 + n, n));
    let mut rib = rib_with(relaxed, &[&peers[0], &peers[1], &peers[2]]);
    for (last, peer) in (1..).zip(&peers) {
        let with = attrs(&[65_000 + last], &format!("10.0.0.{last}"));
        say(
            &mut rib,
            peer,
            &PathAttrs {
                med: Some(last),
                ..with
            },
        );
    }
    assert_eq!(hops(&rib), [(1, 1), (2, 1), (3, 1)]);
    let out = outputs(|o| rib.set_policies(Box::new(NotWith(2)), &[], now(), o));
    assert_eq!(fib(&out).len(), 1, "{out:?}");
    rib.check_multipath();
    assert_eq!(hops(&rib), [(1, 1), (3, 1)]);
    let out = outputs(|o| rib.set_policies(Box::new(crate::AcceptAll), &[], now(), o));
    assert_eq!(fib(&out).len(), 1, "{out:?}");
    assert_eq!(hops(&rib), [(1, 1), (2, 1), (3, 1)]);
}
