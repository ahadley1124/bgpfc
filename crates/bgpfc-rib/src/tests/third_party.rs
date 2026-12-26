//! Whose address a route is sent with (RFC 4271 §5.1.3): that of a router on the link that
//! the neighbor is on too, or ours.

use super::nexthop::{connected, decode_link_local, hops, table};
use super::*;
use crate::nexthop::{KernelChange, KernelRoute, KernelUpdate, OnLink, Via};
use crate::peer::{Link, LinkLocalFormat};
use crate::{NextHopSelf, Origination};

const NET: &str = "192.0.2.0/24";

/// Two external neighbors on one link, one on another, and an internal one on the first.
fn peers() -> [PeerInfo; 4] {
    let mut all = [
        peer("10.0.0.1", 65_001, 1),
        peer("10.0.0.2", 65_002, 2),
        peer("10.1.0.3", 65_003, 3),
        peer("10.0.0.4", LOCAL_AS.0, 4),
    ];
    for p in &mut all {
        p.advertisement_interval = Duration::ZERO;
        if p.kind == PeerKind::External {
            p.options.link = Link::Shared(None);
        }
    }
    all
}

/// A RIB with those neighbors, and the kernel's table with their networks and `more`.
fn rib(peers: &[PeerInfo], more: &[KernelRoute]) -> Rib {
    let mut rib = Rib::new(LOCAL_AS);
    let mut routes = vec![connected("10.0.0.0/24", 2), connected("10.1.0.0/24", 3)];
    routes.extend_from_slice(more);
    outputs(|o| rib.kernel(table(&routes), now(), o));
    for p in peers {
        outputs(|o| rib.peer_up(p.clone(), now(), o));
    }
    rib
}

/// The next hop that each of `peers` is told of for [`NET`] in `out`; `None` for one that is told of none.
fn told(out: &[Output], peers: &[PeerInfo]) -> Vec<Option<IpAddr>> {
    let of = |to: &PeerInfo| {
        let sent = sends(out, to.addr)
            .into_iter()
            .flat_map(|m| decode_sent(m, to));
        let mut hops = sent
            .filter(|m| m.nlri.contains(&p(NET)))
            .filter_map(|m| m.next_hop());
        hops.next().map(IpAddr::V4)
    };
    peers.iter().map(of).collect()
}

/// `next_hop` in a route of the first neighbor, and whom the others are told of.
fn after(next_hop: &str, how: NextHopSelf) -> Vec<Option<IpAddr>> {
    let mut peers = peers();
    for p in &mut peers {
        p.options.next_hop_self = how;
    }
    let mut rib = rib(&peers, &[]);
    let update = announce(&[NET], &attrs(&[65_001], next_hop));
    let out = outputs(|o| rib.update(peers[0].addr, &update, now(), o));
    told(&out, &peers[1..])
}

/// §5.1.3 2): "the speaker can use an IP address of any adjacent router ... provided that peer X
/// shares a common subnet with this address."
#[test]
fn a_neighbor_on_the_link_is_told_of_the_router_there() {
    let ours = Some(peers()[1].local_addr);
    for next_hop in ["10.0.0.1", "10.0.0.9"] {
        let its = Some(ip(next_hop));
        assert_eq!(after(next_hop, NextHopSelf::No), [its, ours, its]);
        assert_eq!(after(next_hop, NextHopSelf::Internal), [its, ours, its]);
        assert_eq!(after(next_hop, NextHopSelf::All), [ours, ours, ours]);
        assert_eq!(after(next_hop, NextHopSelf::External), [ours, ours, ours]);
    }
    // Not of itself.
    let its = Some(ip("10.0.0.2"));
    assert_eq!(after("10.0.0.2", NextHopSelf::No), [None, ours, its]);
}

/// The routes of an internal neighbor go on with our address: it need not be on the link.
#[test]
fn routes_of_an_internal_neighbor_go_through_us() {
    let peers = peers();
    let ours = Some(peers[1].local_addr);
    let mut rib = rib(&peers, &[]);
    let update = announce(&[NET], &attrs(&[65_009], "10.0.0.9"));
    let out = outputs(|o| rib.update(peers[3].addr, &update, now(), o));
    assert_eq!(told(&out, &peers[..3]), [ours; 3]);
}

/// Several routes with the same attributes in one UPDATE, and one alike later.
#[test]
fn every_route_of_an_update_is_sent_alike() {
    let peers = peers();
    let mut rib = rib(&peers, &[]);
    let a = attrs(&[65_001], "10.0.0.9");
    for nets in [
        &["192.0.2.0/24", "198.51.100.0/24"][..],
        &["203.0.113.0/24"],
    ] {
        let out = outputs(|o| rib.update(peers[0].addr, &announce(nets, &a), now(), o));
        let sent: Vec<_> = (sends(&out, peers[1].addr).into_iter())
            .flat_map(|m| decode_sent(m, &peers[1]))
            .collect();
        let n: usize = sent.iter().map(|m| m.nlri.len()).sum();
        assert_eq!(n, nets.len());
        assert!(
            sent.iter()
                .all(|m| m.next_hop() == Some(Ipv4Addr::new(10, 0, 0, 9)))
        );
    }
}

/// §5.1.3 1): a route of the kernel's that is redistributed goes with "the interface address of
/// the router through which the announced network is reachable", and with ours where there is
/// none or another says so.
#[test]
fn a_redistributed_route_names_its_router() {
    let gateway = |to: &str| KernelRoute {
        via: Via::Unicast {
            gateway: Some(ip(to)),
            oif: 2,
            onlink: false,
            labels: bgpfc_wire::encap::Stack::default(),
        },
        ..connected(NET, 2)
    };
    let sent = |route: KernelRoute, how: NextHopSelf| {
        let mut peers = peers();
        for p in &mut peers {
            p.options.next_hop_self = how;
        }
        let mut rib = rib(&peers, &[route]);
        let own = Origination {
            protocols: vec![4],
            ..Origination::default()
        };
        let out = outputs(|o| rib.set_origination(own, now(), o));
        told(&out, &[&peers[..1], &peers[2..]].concat())
    };
    let ours = Some(peers()[1].local_addr);
    let its = Some(ip("10.0.0.9"));
    assert_eq!(sent(gateway("10.0.0.9"), NextHopSelf::No), [its, ours, its]);
    assert_eq!(sent(gateway("10.0.0.9"), NextHopSelf::All), [ours; 3]);
    // A neighbor has the route already.
    assert_eq!(sent(gateway("10.0.0.1"), NextHopSelf::No)[0], None);
    // There is none to name where there are several.
    let several = KernelRoute {
        is_shared: true,
        ..gateway("10.0.0.9")
    };
    assert_eq!(sent(several, NextHopSelf::No), [ours; 3]);
    assert_eq!(sent(connected(NET, 2), NextHopSelf::No), [ours; 3]);
}

/// Two external neighbors on one link with IPv6 addresses, one on another, one internal on the
/// first link, one elsewhere.
fn peers_v6() -> [PeerInfo; 5] {
    let mut all = [
        peer("2001:db8::1", 65_001, 1),
        peer("2001:db8::2", 65_002, 2),
        peer("2001:db8:1::3", 65_003, 3),
        peer("2001:db8::4", LOCAL_AS.0, 4),
        peer("2001:db8:1::5", LOCAL_AS.0, 5),
    ];
    for p in &mut all {
        p.advertisement_interval = Duration::ZERO;
        p.options.on_link_next_hops = p.kind == PeerKind::External;
        p.options.link = if p.kind == PeerKind::External {
            Link::Shared(None)
        } else {
            Link::Near(None)
        };
    }
    all
}

/// The next hop in what `to` is sent.
fn told_v6(out: &[Output], to: &PeerInfo) -> Option<NextHop> {
    decode_link_local(out, to).pop()
}

/// RFC 2545 §3: the link-local address goes with the next hop where that and the neighbor are
/// on one link of ours, "if and only if". One that is link-local alone, for which the RFC has
/// no word, is used on the link of the neighbor, and only told there.
#[test]
fn link_local_addresses_stay_on_their_link() {
    let peers = peers_v6();
    let run = |next_hop: NextHop, format: LinkLocalFormat| {
        let mut peers = peers.clone();
        for p in &mut peers {
            p.options.link_local_format = format;
        }
        let mut rib = Rib::new(LOCAL_AS);
        let routes = [
            connected("2001:db8::/64", 2),
            connected("2001:db8:1::/64", 3),
        ];
        outputs(|o| rib.kernel(table(&routes), now(), o));
        for p in &peers {
            outputs(|o| rib.peer_up(p.clone(), now(), o));
        }
        let mut a = attrs(&[65_001], "10.0.0.1");
        a.next_hop = next_hop;
        let update = announce(&["2001:db8:77::/48"], &a);
        let out = outputs(|o| rib.update(peers[0].addr, &update, now(), o));
        let told = [1, 2, 3, 4].map(|i| told_v6(&out, &peers[i]));
        (fib(&out).first().and_then(|f| f.next_hop.clone()), told)
    };
    let next_hop = |global: &str, link_local: Option<&str>| NextHop::Ipv6 {
        global: global.parse().unwrap(),
        link_local: link_local.map(|a| a.parse().unwrap()),
    };
    let one = |a: &str| Some(next_hop(a, None));
    let two = |a: &str, b: &str| Some(next_hop(a, Some(b)));
    let ours = |i: usize| one(&peers[i].local_addr.to_string());
    let both = next_hop("2001:db8::1", Some("fe80::1"));
    let (_, told) = run(both, LinkLocalFormat::Double);
    let its = two("2001:db8::1", "fe80::1");
    assert_eq!(told, [its, ours(2), its, one("2001:db8::1")]);

    for alone in [
        next_hop("fe80::1", None),
        next_hop("::", Some("fe80::1")),
        next_hop("fe80::1", Some("fe80::1")),
    ] {
        for (format, there) in [
            (LinkLocalFormat::Double, two("fe80::1", "fe80::1")),
            (LinkLocalFormat::Native, two("::", "fe80::1")),
            (LinkLocalFormat::Single, one("fe80::1")),
        ] {
            let (installed, told) = run(alone, format);
            assert_eq!(installed, Some(hops("fe80::1", Some(2))));
            assert_eq!(told, [there, ours(2), ours(3), ours(4)]);
        }
    }
}

/// From a neighbor that is on no link of ours there is no telling which link is meant.
#[test]
fn a_link_local_next_hop_from_afar_is_refused() {
    let mut far = peers_v6()[0].clone();
    for link in [Link::Shared(None), Link::Near(None), Link::Apart] {
        far.options.link = link;
        let mut rib = Rib::new(LOCAL_AS);
        outputs(|o| rib.kernel(table(&[]), now(), o));
        outputs(|o| rib.peer_up(far.clone(), now(), o));
        let mut a = attrs(&[65_001], "10.0.0.1");
        a.next_hop = v6_next_hop("::", "fe80::1");
        let update = announce(&["2001:db8:77::/48"], &a);
        let out = outputs(|o| rib.update(far.addr, &update, now(), o));
        assert!(
            matches!(out[..], [Output::InvalidNextHop { .. }]),
            "{out:?}"
        );
        assert_eq!(rib.routes(V6, p("2001:db8:77::/48")).len(), 0);
    }
}

/// The routes of the kind that the session is not of go with our address of that kind on the
/// interface that has the one of the session, and not at all where it has none.
#[test]
fn our_address_of_the_other_kind_is_on_the_same_interface() {
    let on = |prefix: &str, index: u32, addr: &str| OnLink {
        prefix: p(prefix),
        index,
        addr: ip(addr),
    };
    let networks = [
        on("10.0.0.0/24", 2, "10.0.0.254"),
        on("10.1.0.0/24", 3, "10.1.0.254"),
        on("fe80::/64", 2, "fe80::9"),
        on("2001:db8:1::/64", 3, "2001:db8:1::9"),
        on("2001:db8::/64", 2, "2001:db8::9"),
    ];
    let mut rib = Rib::new(LOCAL_AS);
    let from = peer("2001:db8::1", 65_001, 1);
    let (near, mut other) = (peer("10.0.0.2", 65_002, 2), peer("10.1.0.3", 65_003, 3));
    other.local_addr = ip("10.1.0.254");
    let networks = KernelUpdate::Changes(vec![KernelChange::Networks(networks.to_vec())]);
    outputs(|o| rib.kernel(table(&[connected("2001:db8::/64", 2)]), now(), o));
    for p in [&from, &near, &other] {
        outputs(|o| rib.peer_up(p.clone(), now(), o));
    }
    let mut a = attrs(&[65_001], "10.0.0.1");
    a.next_hop = NextHop::Ipv6 {
        global: "2001:db8::1".parse().unwrap(),
        link_local: None,
    };
    let update = announce(&["2001:db8:77::/48"], &a);
    let out = outputs(|o| rib.update(from.addr, &update, now(), o));
    assert_eq!(told_v6(&out, &near), None);
    // The addresses come.
    let out = outputs(|o| rib.kernel(networks, now(), o));
    for (to, ours) in [(&near, "2001:db8::9"), (&other, "2001:db8:1::9")] {
        let ours = NextHop::Ipv6 {
            global: ours.parse().unwrap(),
            link_local: None,
        };
        assert_eq!(told_v6(&out, to), Some(ours));
    }
}
