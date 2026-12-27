//! Next hops resolved against the kernel's routing table (RFC 4271
//! §9.1.2, §9.1.2.1): a route whose next hop does not resolve is held and
//! never wins, comes back when it resolves, and is installed through the
//! immediate hop of the kernel route that resolves it; a change of the
//! kernel's table decides again only the destinations of the next hops
//! whose resolution it moved.

use std::assert_matches;
use std::collections::BTreeMap;
use std::sync::Mutex;

use bgpfc_rpki::{AffectedPrefixes, Enforcement, ValidationChange, Vrp, VrpSet};
use proptest::prelude::*;
use std::net::Ipv6Addr;

use super::add_path::{Wire, add_path_peer, announce_paths, path_sender, wire, withdraw_paths};
use super::*;
use crate::nexthop::{
    Hop, IgpCost, Kernel, KernelChange, KernelRoute, KernelUpdate, NextHopReport, NextHops,
    NextHopsChanged, OnLink, Resolution, Via,
};
use crate::{Forward, Held, Hops, Imported, Multipath, PathLimit, Policies, Verdict};

pub(super) fn connected(prefix: &str, oif: u32) -> KernelRoute {
    KernelRoute {
        is_shared: false,
        protocol: 4,
        prefix: p(prefix),
        metric: 0,
        via: Via::Unicast {
            gateway: None,
            oif,
            onlink: false,
            labels: bgpfc_wire::encap::Stack::default(),
        },
    }
}

pub(super) fn via(prefix: &str, gateway: &str, oif: u32, metric: u32) -> KernelRoute {
    KernelRoute {
        is_shared: false,
        protocol: 4,
        prefix: p(prefix),
        metric,
        via: Via::Unicast {
            gateway: Some(ip(gateway)),
            oif,
            onlink: false,
            labels: bgpfc_wire::encap::Stack::default(),
        },
    }
}

fn blackhole(prefix: &str) -> KernelRoute {
    KernelRoute {
        is_shared: false,
        protocol: 4,
        prefix: p(prefix),
        metric: 0,
        via: Via::Unreachable,
    }
}

/// A whole table, with interfaces 2 (`eth0`) and 3 (`eth1`).
pub(super) fn table(routes: &[KernelRoute]) -> KernelUpdate {
    KernelUpdate::Table {
        faults: Vec::new(),
        networks: networks(routes),
        link_locals: Vec::new(),
        addresses: Vec::new(),
        routes: routes.to_vec(),
        links: vec![(2, "eth0".to_owned()), (3, "eth1".to_owned())],
    }
}

/// The networks that interfaces have addresses in where `routes` are those that the kernel
/// has made for them.
fn networks(routes: &[KernelRoute]) -> Vec<OnLink> {
    let of = |r: &KernelRoute| match r.via {
        Via::Unicast {
            gateway: None, oif, ..
        } => Some(OnLink {
            prefix: r.prefix,
            index: oif,
            addr: r.prefix.addr(),
        }),
        _ => None,
    };
    routes.iter().filter_map(of).collect()
}

/// [`table`] on a host with the addresses `ours`.
fn table_with(routes: &[KernelRoute], ours: &[IpAddr]) -> KernelUpdate {
    let mut update = table(routes);
    if let KernelUpdate::Table { addresses, .. } = &mut update {
        addresses.extend_from_slice(ours);
    }
    update
}

fn hop(gateway: &str, oif: Option<u32>) -> Hop {
    Hop {
        gateway: ip(gateway),
        oif,
        onlink: false,
        encap: bgpfc_wire::encap::Encap::None,
        source: None,
        metric: None,
    }
}

/// [`hop`] as what a route goes through.
pub(super) fn hops(gateway: &str, oif: Option<u32>) -> Hops {
    hop(gateway, oif).into()
}

fn kernel(rib: &mut Rib, update: KernelUpdate) -> Vec<Output> {
    let out = outputs(|o| rib.kernel(update, now(), o));
    rib.check_next_hops();
    out
}

fn change(rib: &mut Rib, changes: &[KernelChange]) -> Vec<Output> {
    let changes = with_networks(rib, changes);
    kernel(rib, KernelUpdate::Changes(changes))
}

/// `changes` with those of the networks that go with the routes.
fn with_networks(rib: &Rib, changes: &[KernelChange]) -> Vec<KernelChange> {
    let mut now = rib.s.nexthops.kernel_table();
    let is_at = |r: &KernelRoute, p: Prefix, metric: u32| (r.prefix, r.metric) == (p, metric);
    for c in changes {
        match c {
            KernelChange::Route(r) => {
                now.retain(|o| !is_at(o, r.prefix, r.metric));
                now.push(*r);
            }
            KernelChange::Gone { prefix, metric } => now.retain(|o| !is_at(o, *prefix, *metric)),
            _ => {}
        }
    }
    let mut changes = changes.to_vec();
    changes.push(KernelChange::Networks(networks(&now)));
    changes
}

/// The one report of a kernel change, which comes first.
fn report(out: &[Output]) -> &NextHopsChanged {
    let reports: Vec<&NextHopsChanged> = out
        .iter()
        .filter_map(|o| match o {
            Output::NextHops(r) => Some(r),
            _ => None,
        })
        .collect();
    assert_eq!(reports.len(), 1, "{out:?}");
    assert_matches!(out[0], Output::NextHops(_), "{out:?}");
    reports[0]
}

/// Two external peers: e1 sends, e2 receives.
fn two_peers(rib: &mut Rib) -> (PeerInfo, PeerInfo) {
    let e1 = peer("10.0.0.1", 65_001, 1);
    let e2 = peer("10.0.0.2", 65_002, 2);
    outputs(|o| rib.peer_up(e1.clone(), now(), o));
    outputs(|o| rib.peer_up(e2.clone(), now(), o));
    (e1, e2)
}

/// `from`'s routes to `prefixes` with `next_hop`, `AS_PATH` `path`.
fn send(
    rib: &mut Rib,
    from: &PeerInfo,
    prefixes: &[&str],
    path: &[u32],
    next_hop: &str,
) -> Vec<Output> {
    let out = outputs(|o| {
        rib.update(
            from.addr,
            &announce(prefixes, &attrs(path, next_hop)),
            now(),
            o,
        );
    });
    rib.check_next_hops();
    out
}

/// What was sent to `to`: (NLRI, withdrawn).
fn sent(out: &[Output], to: &PeerInfo) -> (Vec<Prefix>, Vec<Prefix>) {
    let mut nlri = Vec::new();
    let mut withdrawn = Vec::new();
    for messages in sends(out, to.addr) {
        for m in decode_sent(messages, to) {
            nlri.extend(m.nlri);
            withdrawn.extend(m.withdrawn);
            if let Some(r) = m.mp_reach {
                nlri.extend(r.nlri);
            }
            if let Some(u) = m.mp_unreach {
                withdrawn.extend(u.withdrawn);
            }
        }
    }
    (nlri, withdrawn)
}

/// Each route to `prefix`: its peer and why it is held.
fn kept(rib: &Rib, prefix: &str) -> Vec<(IpAddr, Option<Held>)> {
    let family = if prefix.contains(':') { V6 } else { V4 };
    rib.routes(family, p(prefix))
        .iter()
        .map(|r| (r.peer, r.held))
        .collect()
}

fn resolution(rib: &Rib, next_hop: &str) -> Resolution {
    rib.next_hops()
        .into_iter()
        .find(|r| r.to.addr == ip(next_hop))
        .map(|r| r.resolution)
        .unwrap()
}

#[test]
fn without_a_kernel_table_every_next_hop_resolves_to_itself() {
    // Until it is given a kernel table, the library resolves every next
    // hop to itself with no interface, as before resolution existed: a
    // next hop on no network the router is attached to is chosen,
    // installed and advertised like any other. bgpfcd gives the table
    // before any session starts.
    let mut rib = Rib::new(LOCAL_AS);
    let (e1, e2) = two_peers(&mut rib);
    let out = send(&mut rib, &e1, &["192.0.2.0/24"], &[65_001], "203.0.113.99");
    assert_eq!(
        fib(&out),
        vec![FibChange {
            family: V4,
            prefix: p("192.0.2.0/24"),
            next_hop: Some(hops("203.0.113.99", None)),
            previous: None,
        }]
    );
    assert_eq!(sends(&out, e2.addr).len(), 1);
    assert_eq!(
        rib.next_hops(),
        vec![NextHopReport {
            to: ip("203.0.113.99").into(),
            resolution: Resolution::Resolved {
                cost: 0,
                hop: hop("203.0.113.99", None),
                through: None
            },
            interface: None,
            routes: 1,
            label: None,
        }]
    );
    assert_eq!(rib.kernel_routes(), None);
    assert_eq!(
        rib.fib_routes().collect::<Vec<_>>(),
        vec![(p("192.0.2.0/24"), hops("203.0.113.99", None))]
    );
}

#[test]
fn unresolvable_next_hops_are_held_and_never_win() {
    // RFC 4271 §9.1.2: "If the NEXT_HOP attribute of a BGP route depicts
    // an address that is not resolvable ... the BGP route MUST be
    // excluded from the Phase 2 decision function." Kept in the
    // Adj-RIB-In all the same.
    let mut rib = Rib::new(LOCAL_AS);
    kernel(&mut rib, table(&[connected("10.0.0.0/24", 2)]));
    let (e1, e2) = two_peers(&mut rib);
    let out = send(&mut rib, &e1, &["192.0.2.0/24"], &[65_001], "203.0.113.99");
    assert_eq!(out, vec![]);
    assert_eq!(
        kept(&rib, "192.0.2.0/24"),
        vec![(e1.addr, Some(Held::NextHop))]
    );
    assert_eq!(rib.loc_rib(V4).count(), 0);
    assert_eq!(rib.candidates(V4, p("192.0.2.0/24")).len(), 0);
    assert_eq!(rib.held(V4).count(), 1);
    assert_eq!(Held::NextHop.to_string(), "next-hop");
    // A worse route through a next hop that resolves wins: the held one
    // is no candidate at all, however much better its path.
    let e3 = peer("10.0.0.3", 65_003, 3);
    outputs(|o| rib.peer_up(e3.clone(), now(), o));
    let out = send(
        &mut rib,
        &e3,
        &["192.0.2.0/24"],
        &[65_003, 64_500, 64_501],
        "10.0.0.3",
    );
    assert_eq!(
        fib(&out),
        vec![FibChange {
            family: V4,
            prefix: p("192.0.2.0/24"),
            next_hop: Some(hops("10.0.0.3", Some(2))),
            previous: None,
        }]
    );
    assert_eq!(sent(&out, &e2).0, vec![p("192.0.2.0/24")]);
    assert_eq!(
        kept(&rib, "192.0.2.0/24"),
        vec![(e3.addr, None), (e1.addr, Some(Held::NextHop))]
    );
    assert_eq!(resolution(&rib, "203.0.113.99"), Resolution::Unresolved);
}

#[test]
fn a_route_comes_back_when_its_next_hop_resolves() {
    let mut rib = Rib::new(LOCAL_AS);
    kernel(&mut rib, table(&[connected("10.0.0.0/24", 2)]));
    let (e1, e2) = two_peers(&mut rib);
    send(&mut rib, &e1, &["192.0.2.0/24"], &[65_001], "203.0.113.99");
    // A route to the next hop appears: the route is used, with no UPDATE.
    let route = via("203.0.113.0/24", "10.0.0.9", 2, 0);
    let out = change(&mut rib, &[KernelChange::Route(route)]);
    let r = report(&out);
    assert_eq!(
        (
            r.resolved,
            r.unresolved,
            r.moved,
            r.held,
            r.released,
            r.best_changed
        ),
        (1, 0, 0, 0, 1, 1)
    );
    assert_eq!(
        r.next_hops,
        vec![NextHopReport {
            to: ip("203.0.113.99").into(),
            resolution: Resolution::Resolved {
                cost: 0,
                hop: hop("10.0.0.9", Some(2)),
                through: Some(p("203.0.113.0/24")),
            },
            interface: Some("eth0".to_owned()),
            routes: 1,
            label: None,
        }]
    );
    assert_eq!(
        r.next_hops[0].to_string(),
        "203.0.113.99 via 10.0.0.9 dev eth0"
    );
    assert_eq!(
        fib(&out),
        vec![FibChange {
            family: V4,
            prefix: p("192.0.2.0/24"),
            next_hop: Some(hops("10.0.0.9", Some(2))),
            previous: None,
        }]
    );
    assert_eq!(sent(&out, &e2), (vec![p("192.0.2.0/24")], vec![]));
    assert_eq!(kept(&rib, "192.0.2.0/24"), vec![(e1.addr, None)]);
    // And it goes again with the kernel's route.
    let out = change(
        &mut rib,
        &[KernelChange::Gone {
            prefix: p("203.0.113.0/24"),
            metric: 0,
        }],
    );
    let r = report(&out);
    assert_eq!((r.unresolved, r.held, r.best_changed), (1, 1, 1));
    assert_eq!(r.next_hops[0].to_string(), "203.0.113.99 unresolved");
    assert_eq!(
        fib(&out),
        vec![FibChange {
            family: V4,
            prefix: p("192.0.2.0/24"),
            next_hop: None,
            previous: Some(hops("10.0.0.9", Some(2))),
        }]
    );
    assert_eq!(sent(&out, &e2), (vec![], vec![p("192.0.2.0/24")]));
    assert_eq!(
        kept(&rib, "192.0.2.0/24"),
        vec![(e1.addr, Some(Held::NextHop))]
    );
    // A change of an interface's name alone moves nothing.
    let out = change(
        &mut rib,
        &[KernelChange::Link {
            index: 2,
            name: "wan".to_owned(),
        }],
    );
    assert_eq!(out, vec![]);
}

#[test]
fn resolution_takes_the_longest_match_and_the_lowest_metric() {
    // RFC 4271 §9.1.2.1 1): "only the longest matching route SHOULD be
    // considered"; among routes to that prefix the kernel uses the lowest
    // metric, and so does the resolution.
    let mut rib = Rib::new(LOCAL_AS);
    kernel(
        &mut rib,
        table(&[
            via("192.0.2.0/24", "10.0.0.9", 2, 10),
            via("192.0.2.0/24", "10.0.0.8", 3, 5),
            via("192.0.2.0/28", "10.0.0.7", 2, 100),
            connected("10.0.0.0/24", 2),
        ]),
    );
    let (e1, _) = two_peers(&mut rib);
    send(&mut rib, &e1, &["198.51.100.0/24"], &[65_001], "192.0.2.1");
    send(
        &mut rib,
        &e1,
        &["198.51.101.0/24"],
        &[65_001],
        "192.0.2.100",
    );
    let resolved = |gateway, oif, through| Resolution::Resolved {
        cost: 0,
        hop: hop(gateway, Some(oif)),
        through: Some(p(through)),
    };
    assert_eq!(
        resolution(&rib, "192.0.2.1"),
        resolved("10.0.0.7", 2, "192.0.2.0/28")
    );
    assert_eq!(
        resolution(&rib, "192.0.2.100"),
        resolved("10.0.0.8", 3, "192.0.2.0/24")
    );
    // The lowest metric goes: the next one is used, a move.
    let out = change(
        &mut rib,
        &[KernelChange::Gone {
            prefix: p("192.0.2.0/24"),
            metric: 5,
        }],
    );
    let r = report(&out);
    assert_eq!((r.moved, r.best_changed), (1, 0));
    assert_eq!(
        resolution(&rib, "192.0.2.100"),
        resolved("10.0.0.9", 2, "192.0.2.0/24")
    );
    assert_eq!(
        fib(&out),
        vec![FibChange {
            family: V4,
            prefix: p("198.51.101.0/24"),
            next_hop: Some(hops("10.0.0.9", Some(2))),
            previous: Some(hops("10.0.0.8", Some(3))),
        }]
    );
    assert_eq!(rib.kernel_routes(), Some(3));
}

#[test]
fn our_routes_and_blackholes_resolve_nothing_and_default_routes_if_told_to() {
    // What reaches the RIB is what the FIB's filter keeps: never bgpfcd's
    // own routes (`bgpfc_fib::kernel::relevant`); blackholes are kept.
    // A more specific blackhole shadows a covering route, as in the kernel.
    let mut rib = Rib::new(LOCAL_AS);
    kernel(
        &mut rib,
        table(&[
            connected("192.0.2.0/24", 2),
            blackhole("192.0.2.66/32"),
            via("0.0.0.0/0", "192.0.2.254", 2, 0),
            via("::/0", "fe80::1", 2, 0),
        ]),
    );
    assert_eq!(rib.kernel_routes(), Some(4));
    let (e1, _) = two_peers(&mut rib);
    send(&mut rib, &e1, &["198.51.100.0/24"], &[65_001], "192.0.2.66");
    send(&mut rib, &e1, &["198.51.101.0/24"], &[65_001], "192.0.2.67");
    send(
        &mut rib,
        &e1,
        &["198.51.102.0/24"],
        &[65_001],
        "203.0.113.1",
    );
    send(
        &mut rib,
        &e1,
        &["2001:db8:1::/48"],
        &[65_001],
        "2001:db8::1",
    );
    assert_eq!(resolution(&rib, "192.0.2.66"), Resolution::Unresolved);
    assert!(resolution(&rib, "192.0.2.67").is_resolved());
    assert_eq!(resolution(&rib, "203.0.113.1"), Resolution::Unresolved);
    assert_eq!(resolution(&rib, "2001:db8::1"), Resolution::Unresolved);
    let best = |rib: &Rib| -> Vec<Prefix> {
        let all = [V4, V6].map(|f| rib.loc_rib(f).map(|(p, _)| p).collect::<Vec<_>>());
        all.concat()
    };
    assert_eq!(best(&rib), [p("198.51.101.0/24")]);
    // RFC 4271 §9.1.2.1 1): a default route matches every next hop, where no other does.
    let out = outputs(|o| rib.set_through_default(true, now(), o));
    rib.check_next_hops();
    let mut installed: Vec<_> = fib(&out)
        .into_iter()
        .map(|f| (f.prefix, f.next_hop))
        .collect();
    installed.sort_by_key(|(p, _)| *p);
    assert_eq!(
        installed,
        [
            (p("198.51.102.0/24"), Some(hops("192.0.2.254", Some(2)))),
            (p("2001:db8:1::/48"), Some(hops("fe80::1", Some(2)))),
        ]
    );
    assert_eq!(resolution(&rib, "192.0.2.66"), Resolution::Unresolved);
    assert_eq!(best(&rib).len(), 3);
    // It goes, and comes back.
    let (prefix, metric) = (p("0.0.0.0/0"), 0);
    change(&mut rib, &[KernelChange::Gone { prefix, metric }]);
    assert_eq!(best(&rib), [p("198.51.101.0/24"), p("2001:db8:1::/48")]);
    let back = via("0.0.0.0/0", "192.0.2.254", 2, 0);
    change(&mut rib, &[KernelChange::Route(back)]);
    assert_eq!(best(&rib).len(), 3);
    outputs(|o| rib.set_through_default(false, now(), o));
    rib.check_next_hops();
    assert_eq!(best(&rib), [p("198.51.101.0/24")]);
}

/// RFC 4271 §9.1.2: "if it would become unresolvable if the route was installed in the routing
/// table, the BGP route MUST be excluded": one that covers its own next hop, and is more
/// specific than what leads there. From one hop away the next hop is on the link.
#[test]
fn a_route_does_not_lead_to_its_own_next_hop() {
    let far = super::peer("10.1.0.9", LOCAL_AS.0, 9);
    let mut near = super::peer("10.0.0.1", 65_001, 1);
    near.options.on_link_next_hops = true;
    let mut rib = Rib::new(LOCAL_AS);
    outputs(|o| rib.set_through_default(true, now(), o));
    let routes = [
        connected("10.0.0.0/24", 2),
        via("0.0.0.0/0", "10.0.0.254", 2, 0),
    ];
    kernel(&mut rib, table(&routes));
    for p in [&near, &far] {
        outputs(|o| rib.peer_up(p.clone(), now(), o));
    }
    let nets = ["10.8.0.0/16", "10.8.1.0/24", "10.9.0.0/16"];
    let a = attrs(&[65_009], "10.8.1.1");
    outputs(|o| rib.update(far.addr, &announce(&nets, &a), now(), o));
    let used = |rib: &Rib| -> Vec<Prefix> { rib.loc_rib(V4).map(|(p, _)| p).collect() };
    assert_eq!(used(&rib), [p("10.9.0.0/16")]);
    rib.check_next_hops();
    // A route to the next hop that is more specific than theirs, by the same way.
    let more = via("10.8.1.0/25", "10.0.0.254", 2, 0);
    change(&mut rib, &[KernelChange::Route(more)]);
    assert_eq!(used(&rib).len(), 3);
    let (prefix, metric) = (more.prefix, more.metric);
    change(&mut rib, &[KernelChange::Gone { prefix, metric }]);
    assert_eq!(used(&rib), [p("10.9.0.0/16")]);
    // On a network of ours.
    let a = attrs(&[65_001], "10.0.0.1");
    outputs(|o| rib.update(near.addr, &announce(&["10.0.0.0/25"], &a), now(), o));
    rib.check_next_hops();
    assert_eq!(used(&rib), [p("10.0.0.0/25"), p("10.9.0.0/16")]);
}

#[test]
fn install_goes_through_the_immediate_gateway_and_interface() {
    // A next hop on a connected network is installed through itself, now
    // with its interface; one further away through the gateway of the
    // kernel route that resolves it (BIRD's `gateway recursive`, FRR).
    // An IPv6 route through a link-local gateway gives its interface.
    let mut rib = Rib::new(LOCAL_AS);
    kernel(
        &mut rib,
        table(&[
            connected("10.0.0.0/24", 2),
            via("192.0.2.0/24", "10.0.0.9", 3, 0),
            via("2001:db8:7::/48", "fe80::1", 3, 1024),
        ]),
    );
    let (e1, _) = two_peers(&mut rib);
    send(&mut rib, &e1, &["198.51.100.0/24"], &[65_001], "10.0.0.1");
    send(&mut rib, &e1, &["198.51.101.0/24"], &[65_001], "192.0.2.1");
    send(
        &mut rib,
        &e1,
        &["2001:db8:1::/48"],
        &[65_001],
        "2001:db8:7::5",
    );
    assert_eq!(
        rib.fib_routes().collect::<Vec<_>>(),
        vec![
            (p("198.51.100.0/24"), hops("10.0.0.1", Some(2))),
            (p("198.51.101.0/24"), hops("10.0.0.9", Some(3))),
            (p("2001:db8:1::/48"), hops("fe80::1", Some(3))),
        ]
    );
    assert_eq!(
        rib.fib_routes_after(Some(p("198.51.100.0/24")))
            .map(|(p, _)| p)
            .collect::<Vec<_>>(),
        vec![p("198.51.101.0/24"), p("2001:db8:1::/48")]
    );
}

#[test]
fn an_onlink_gateway_is_installed_onlink() {
    // An IGP's route over an unnumbered link: its gateway is on the link
    // though no route covers it (`onlink`), and the kernel takes a route
    // through such a gateway only so marked. A next hop the route covers
    // itself, as a device route's, is on the link by that route.
    let mut rib = Rib::new(LOCAL_AS);
    let onlink = |prefix: &str, gateway: Option<&str>| KernelRoute {
        is_shared: false,
        protocol: 4,
        prefix: p(prefix),
        metric: 20,
        via: Via::Unicast {
            gateway: gateway.map(ip),
            oif: 3,
            onlink: true,
            labels: bgpfc_wire::encap::Stack::default(),
        },
    };
    kernel(
        &mut rib,
        table(&[
            onlink("10.255.0.30/32", Some("192.168.77.1")),
            onlink("10.0.0.0/24", None),
        ]),
    );
    let (e1, _) = two_peers(&mut rib);
    send(&mut rib, &e1, &["203.0.113.0/24"], &[65_001], "10.255.0.30");
    send(&mut rib, &e1, &["198.51.100.0/24"], &[65_001], "10.0.0.1");
    let through = Hop {
        onlink: true,
        ..hop("192.168.77.1", Some(3))
    };
    assert_eq!(
        rib.fib_routes().collect::<Vec<_>>(),
        vec![
            (p("198.51.100.0/24"), hops("10.0.0.1", Some(3))),
            (p("203.0.113.0/24"), through.into()),
        ]
    );
    let report = rib
        .next_hops()
        .into_iter()
        .find(|n| n.to.addr == ip("10.255.0.30"))
        .unwrap();
    assert_eq!(
        report.to_string(),
        "10.255.0.30 via 192.168.77.1 dev eth1 onlink"
    );
}

#[test]
fn a_moved_next_hop_changes_the_fib_and_sends_nothing() {
    // RFC 4271 §5.1.3: an external peer gets our address as the next
    // hop, an internal one the BGP next hop; neither sees the gateway, so
    // a move is the FIB's alone.
    let mut rib = Rib::new(LOCAL_AS);
    kernel(&mut rib, table(&[via("192.0.2.0/24", "10.0.0.9", 2, 0)]));
    let (e1, _) = two_peers(&mut rib);
    let i1 = peer("10.0.0.5", 65_000, 5);
    outputs(|o| rib.peer_up(i1.clone(), now(), o));
    send(&mut rib, &e1, &["198.51.100.0/24"], &[65_001], "192.0.2.1");
    let out = change(
        &mut rib,
        &[KernelChange::Route(via("192.0.2.0/24", "10.0.0.8", 3, 0))],
    );
    let r = report(&out);
    assert_eq!(
        (
            r.resolved,
            r.unresolved,
            r.moved,
            r.held,
            r.released,
            r.best_changed
        ),
        (0, 0, 1, 0, 0, 0)
    );
    assert_eq!(
        out[1..],
        [Output::Fib(FibChange {
            family: V4,
            prefix: p("198.51.100.0/24"),
            next_hop: Some(hops("10.0.0.8", Some(3))),
            previous: Some(hops("10.0.0.9", Some(2))),
        })]
    );
    // A more specific route through the same hop changes what resolves
    // the next hop, and nothing else.
    let out = change(
        &mut rib,
        &[KernelChange::Route(via("192.0.2.0/25", "10.0.0.8", 3, 0))],
    );
    assert_eq!(out, vec![]);
    assert_eq!(
        resolution(&rib, "192.0.2.1"),
        Resolution::Resolved {
            cost: 0,
            hop: hop("10.0.0.8", Some(3)),
            through: Some(p("192.0.2.0/25")),
        }
    );
}

pub(super) fn vrps(list: &[(&str, u8, u32)]) -> VrpSet {
    list.iter()
        .map(|&(prefix, max, asn)| Vrp::new(p(prefix), max, Asn(asn)).unwrap())
        .collect()
}

pub(super) fn all(set: VrpSet) -> ValidationChange {
    ValidationChange {
        keys: false,
        source: Arc::new(set),
        affected: AffectedPrefixes::All,
        aspa: false,
    }
}

#[test]
fn rpki_holds_come_before_next_hop_holds() {
    // Policy and the operator's enforcement are Phase 1 (RFC 6811 §5);
    // resolvability is RFC 4271 §9.1.2's Phase 2 exclusion: a route held
    // for its validation state shows that reason whatever its next hop.
    let mut rib = Rib::new(LOCAL_AS);
    kernel(&mut rib, table(&[connected("10.0.0.0/24", 2)]));
    outputs(|o| rib.set_enforcement(Enforcement::DropInvalid, now(), o));
    let (e1, _) = two_peers(&mut rib);
    outputs(|o| {
        rib.validation_changed(all(vrps(&[("192.0.2.0/24", 24, 64_497)])), now(), o);
    });
    send(
        &mut rib,
        &e1,
        &["192.0.2.0/24"],
        &[65_001, 64_496],
        "203.0.113.99",
    );
    assert_eq!(
        kept(&rib, "192.0.2.0/24"),
        vec![(e1.addr, Some(Held::Enforcement))]
    );
    // Valid now: admitted by enforcement, held by its next hop.
    outputs(|o| {
        rib.validation_changed(all(vrps(&[("192.0.2.0/24", 24, 64_496)])), now(), o);
    });
    rib.check_next_hops();
    assert_eq!(
        kept(&rib, "192.0.2.0/24"),
        vec![(e1.addr, Some(Held::NextHop))]
    );
    let out = change(
        &mut rib,
        &[KernelChange::Route(via("203.0.113.0/24", "10.0.0.9", 2, 0))],
    );
    assert_eq!(report(&out).released, 1);
    assert_eq!(kept(&rib, "192.0.2.0/24"), vec![(e1.addr, None)]);
    // Invalid again, while it resolves: held for that.
    outputs(|o| {
        rib.validation_changed(all(vrps(&[("192.0.2.0/24", 24, 64_497)])), now(), o);
    });
    rib.check_next_hops();
    assert_eq!(
        kept(&rib, "192.0.2.0/24"),
        vec![(e1.addr, Some(Held::Enforcement))]
    );
    // Its next hop going changes nothing for it: no route moves.
    let out = change(
        &mut rib,
        &[KernelChange::Gone {
            prefix: p("203.0.113.0/24"),
            metric: 0,
        }],
    );
    let r = report(&out);
    assert_eq!(
        (r.unresolved, r.held, r.released, r.best_changed),
        (1, 0, 0, 0)
    );
    assert_eq!(
        kept(&rib, "192.0.2.0/24"),
        vec![(e1.addr, Some(Held::Enforcement))]
    );
}

/// `next-hop self` on import: every route's next hop becomes the
/// session's local address.
struct NextHopSelf;

impl Policies for NextHopSelf {
    fn import(
        &self,
        peer: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        a: &AttrSet,
        _: RovState,
    ) -> Imported {
        let IpAddr::V4(local) = peer.local_addr else {
            return Verdict::Accept.into();
        };
        let mut a = a.unpack();
        a.next_hop = NextHop::Ipv4(local);
        Verdict::Modified(a.into()).into()
    }

    fn export(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> Verdict {
        Verdict::Accept
    }
}

#[test]
fn the_next_hop_is_the_one_import_policy_set() {
    // The route is used with the attributes import policy gave it: its
    // next hop is the one to resolve, and a route held for it keeps them.
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(NextHopSelf));
    kernel(&mut rib, table(&[connected("10.0.0.0/24", 2)]));
    let (e1, _) = two_peers(&mut rib);
    let out = send(&mut rib, &e1, &["192.0.2.0/24"], &[65_001], "203.0.113.99");
    assert_eq!(fib(&out)[0].next_hop, Some(hops("10.0.0.254", Some(2))));
    let addrs: Vec<IpAddr> = rib.next_hops().iter().map(|r| r.to.addr).collect();
    assert_eq!(addrs, vec![ip("10.0.0.254")]);
    // The connected network goes: held, with the policy's next hop.
    let out = change(
        &mut rib,
        &[KernelChange::Gone {
            prefix: p("10.0.0.0/24"),
            metric: 0,
        }],
    );
    assert_eq!(report(&out).held, 1);
    let r = &rib.routes(V4, p("192.0.2.0/24"))[0];
    assert_eq!(r.held, Some(Held::NextHop));
    assert_eq!(r.attrs.next_hop_addr(), ip("10.0.0.254"));
}

/// Accepts every route, counting the questions import policy is asked.
struct Counting(Arc<Mutex<usize>>);

impl Policies for Counting {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> Imported {
        *self.0.lock().unwrap() += 1;
        Verdict::Accept.into()
    }

    fn export(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> Verdict {
        Verdict::Accept
    }
}

#[test]
fn only_destinations_of_the_changed_next_hop_are_decided_again() {
    let asked = Arc::new(Mutex::new(0));
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(Counting(Arc::clone(&asked))));
    kernel(
        &mut rib,
        table(&[
            connected("10.0.0.0/24", 2),
            via("192.0.2.0/24", "10.0.0.9", 2, 0),
        ]),
    );
    let (e1, e2) = two_peers(&mut rib);
    let e3 = peer("10.0.0.3", 65_003, 3);
    outputs(|o| rib.peer_up(e3.clone(), now(), o));
    send(
        &mut rib,
        &e1,
        &["198.51.100.0/24", "203.0.113.0/24"],
        &[65_001],
        "192.0.2.1",
    );
    send(
        &mut rib,
        &e3,
        &["100.64.0.0/24", "100.64.1.0/24"],
        &[65_003],
        "10.0.0.3",
    );
    let before: Vec<Arc<AttrSet>> = ["100.64.0.0/24", "100.64.1.0/24"]
        .iter()
        .map(|d| Arc::clone(rib.routes(V4, p(d))[0].attrs))
        .collect();
    *asked.lock().unwrap() = 0;
    let out = change(
        &mut rib,
        &[KernelChange::Gone {
            prefix: p("192.0.2.0/24"),
            metric: 0,
        }],
    );
    // Policy is not asked: a next hop changes nothing it decided.
    assert_eq!(*asked.lock().unwrap(), 0);
    let changed: Vec<Prefix> = fib(&out).iter().map(|c| c.prefix).collect();
    assert_eq!(changed, vec![p("198.51.100.0/24"), p("203.0.113.0/24")]);
    assert_eq!(
        sent(&out, &e2).1,
        vec![p("198.51.100.0/24"), p("203.0.113.0/24")]
    );
    for (d, a) in ["100.64.0.0/24", "100.64.1.0/24"].iter().zip(&before) {
        let r = &rib.routes(V4, p(d))[0];
        assert!(Arc::ptr_eq(r.attrs, a), "{d}");
        assert_eq!(r.held, None);
    }
    // The other next hop's routes are untouched; its report is unchanged.
    assert!(resolution(&rib, "10.0.0.3").is_resolved());
}

#[test]
fn dry_run_previous_is_the_hop_the_fib_was_given() {
    // The FIB in dry-run reports each change against `previous`, which
    // must be what it was given last for the prefix: the hop before the
    // kernel change, not the one after.
    let mut rib = Rib::new(LOCAL_AS);
    kernel(&mut rib, table(&[via("192.0.2.0/24", "10.0.0.9", 2, 0)]));
    let (e1, _) = two_peers(&mut rib);
    let mut given: BTreeMap<Prefix, Hops> = BTreeMap::new();
    let mut follow = |out: &[Output]| {
        for c in fib(out) {
            assert_eq!(c.previous, given.get(&c.prefix).cloned(), "{c:?}");
            match c.next_hop {
                Some(h) => given.insert(c.prefix, h),
                None => given.remove(&c.prefix),
            };
        }
    };
    follow(&send(
        &mut rib,
        &e1,
        &["198.51.100.0/24"],
        &[65_001],
        "192.0.2.1",
    ));
    for update in [
        vec![KernelChange::Route(via("192.0.2.0/24", "10.0.0.8", 3, 0))],
        vec![KernelChange::Gone {
            prefix: p("192.0.2.0/24"),
            metric: 0,
        }],
        vec![KernelChange::Route(via("192.0.2.0/24", "10.0.0.7", 2, 0))],
        vec![
            KernelChange::Route(blackhole("192.0.2.0/26")),
            KernelChange::Route(via("192.0.2.0/25", "10.0.0.6", 3, 0)),
        ],
    ] {
        follow(&change(&mut rib, &update));
    }
    follow(&kernel(
        &mut rib,
        table(&[via("192.0.2.0/24", "10.0.0.5", 2, 0)]),
    ));
    assert_eq!(
        given.into_iter().collect::<Vec<_>>(),
        rib.fib_routes().collect::<Vec<_>>()
    );
}

#[test]
fn a_table_resync_resolves_every_next_hop_again() {
    let mut rib = Rib::new(LOCAL_AS);
    kernel(
        &mut rib,
        table(&[
            connected("10.0.0.0/24", 2),
            via("192.0.2.0/24", "10.0.0.9", 2, 0),
        ]),
    );
    let (e1, _) = two_peers(&mut rib);
    send(&mut rib, &e1, &["198.51.100.0/24"], &[65_001], "192.0.2.1");
    send(&mut rib, &e1, &["198.51.101.0/24"], &[65_001], "10.0.0.7");
    send(
        &mut rib,
        &e1,
        &["198.51.102.0/24"],
        &[65_001],
        "203.0.113.1",
    );
    // The interface went: the table read again has neither route, and a
    // route to 203.0.113.0/24 appeared through another interface.
    let out = kernel(&mut rib, table(&[via("203.0.113.0/24", "10.1.0.1", 3, 0)]));
    let r = report(&out);
    assert_eq!(
        (
            r.resolved,
            r.unresolved,
            r.moved,
            r.held,
            r.released,
            r.best_changed
        ),
        (1, 2, 0, 2, 1, 3)
    );
    let shown: Vec<String> = r.next_hops.iter().map(ToString::to_string).collect();
    assert_eq!(
        shown,
        vec![
            "10.0.0.7 unresolved",
            "192.0.2.1 unresolved",
            "203.0.113.1 via 10.1.0.1 dev eth1",
        ]
    );
    assert_eq!(rib.kernel_routes(), Some(1));
    // The same table again changes nothing.
    let out = kernel(&mut rib, table(&[via("203.0.113.0/24", "10.1.0.1", 3, 0)]));
    assert_eq!(out, vec![]);
}

#[test]
fn withdrawals_go_at_once_and_returns_wait_for_the_interval() {
    // RFC 4271 §9.2.1.1: a change within the advertisement interval
    // waits for its end; bgpfc never holds a withdrawal back. A next hop
    // that flaps costs a neighbor one announcement per interval.
    let t0 = Instant::now();
    let mut rib = Rib::new(LOCAL_AS);
    let at = |rib: &mut Rib, s: u64, update: KernelUpdate| {
        let out = outputs(|o| rib.kernel(update, t0 + Duration::from_secs(s), o));
        rib.check_next_hops();
        out
    };
    at(&mut rib, 0, table(&[via("192.0.2.0/24", "10.0.0.9", 2, 0)]));
    let e1 = peer("10.0.0.1", 65_001, 1);
    let e2 = PeerInfo {
        advertisement_interval: Duration::from_secs(30),
        ..peer("10.0.0.2", 65_002, 2)
    };
    outputs(|o| rib.peer_up(e1.clone(), t0, o));
    outputs(|o| rib.peer_up(e2.clone(), t0, o));
    let out = outputs(|o| {
        rib.update(
            e1.addr,
            &announce(&["198.51.100.0/24"], &attrs(&[65_001], "192.0.2.1")),
            t0,
            o,
        );
    });
    assert_eq!(sent(&out, &e2).0, vec![p("198.51.100.0/24")]);
    let gone = KernelUpdate::Changes(vec![KernelChange::Gone {
        prefix: p("192.0.2.0/24"),
        metric: 0,
    }]);
    let back = KernelUpdate::Changes(vec![KernelChange::Route(via(
        "192.0.2.0/24",
        "10.0.0.9",
        2,
        0,
    ))]);
    let out = at(&mut rib, 1, gone.clone());
    assert_eq!(sent(&out, &e2), (vec![], vec![p("198.51.100.0/24")]));
    let out = at(&mut rib, 2, back.clone());
    assert_eq!(fib(&out).len(), 1, "installed at once");
    assert_eq!(
        sent(&out, &e2),
        (vec![], vec![]),
        "announced at the interval's end"
    );
    let out = at(&mut rib, 3, gone);
    assert_eq!(sent(&out, &e2), (vec![], vec![]), "it never had it");
    let out = at(&mut rib, 4, back);
    assert_eq!(sent(&out, &e2), (vec![], vec![]));
    // Nothing until the interval since the announcement at t0 ends.
    let mut announced = None;
    for s in 5..=40 {
        let out = outputs(|o| rib.flush(t0 + Duration::from_secs(s), o));
        let (nlri, withdrawn) = sent(&out, &e2);
        assert_eq!(withdrawn, vec![]);
        if !nlri.is_empty() {
            assert_eq!(nlri, vec![p("198.51.100.0/24")]);
            announced = Some(s);
            break;
        }
    }
    // 30 s after the announcement at t0: the withdrawal in between does
    // not end the interval early, and the flaps within it cost nothing.
    assert_eq!(announced, Some(30));
}

#[test]
fn held_counts_follow_next_hop_holds() {
    let mut rib = Rib::new(LOCAL_AS);
    kernel(&mut rib, table(&[connected("10.0.0.0/24", 2)]));
    let (e1, _) = two_peers(&mut rib);
    let held = |rib: &Rib| {
        let s = rib.peer_stats(e1.addr).unwrap();
        (s.received[0].1, s.held[0].1)
    };
    send(
        &mut rib,
        &e1,
        &["198.51.100.0/24", "198.51.101.0/24", "198.51.102.0/24"],
        &[65_001],
        "192.0.2.1",
    );
    assert_eq!(held(&rib), (3, 3));
    outputs(|o| rib.update(e1.addr, &withdraw(&["198.51.100.0/24"]), now(), o));
    rib.check_next_hops();
    assert_eq!(held(&rib), (2, 2));
    change(
        &mut rib,
        &[KernelChange::Route(connected("192.0.2.0/24", 3))],
    );
    assert_eq!(held(&rib), (2, 0));
    // One moves to a next hop that does not resolve.
    send(
        &mut rib,
        &e1,
        &["198.51.101.0/24"],
        &[65_001],
        "203.0.113.1",
    );
    assert_eq!(held(&rib), (2, 1));
    change(
        &mut rib,
        &[KernelChange::Gone {
            prefix: p("192.0.2.0/24"),
            metric: 0,
        }],
    );
    assert_eq!(held(&rib), (2, 2));
    outputs(|o| rib.peer_down(e1.addr, now(), o));
    rib.check_next_hops();
    assert_eq!(rib.next_hops(), vec![]);
}

// --- properties ------------------------------------------------------------

/// A kernel route from a few bits, so that random ones nest and collide.
fn kernel_route() -> impl Strategy<Value = KernelRoute> {
    (any::<u8>(), 1u8..=12, 0u32..3, prop::option::of(0u32..3)).prop_map(
        |(bits, len, metric, gateway)| KernelRoute {
            is_shared: false,
            protocol: 4,
            prefix: Prefix::new(IpAddr::from([bits & 0xf0, 0, 0, 0]), len).unwrap(),
            metric,
            via: match gateway {
                Some(g) => Via::Unicast {
                    gateway: Some(IpAddr::from([10, 9, 0, u8::try_from(g).unwrap()])),
                    oif: g + 2,
                    onlink: false,
                    labels: bgpfc_wire::encap::Stack::default(),
                },
                None => Via::Unreachable,
            },
        },
    )
}

proptest! {
    /// The longest match and lowest metric, against a scan of every route.
    #[test]
    fn lookup_matches_a_linear_scan(
        routes in proptest::collection::vec((kernel_route(), any::<bool>()), 0..40),
        addrs in proptest::collection::vec(any::<u8>(), 1..16),
    ) {
        let mut k = Kernel::default();
        let mut model: BTreeMap<(Prefix, u32), Via> = BTreeMap::new();
        for (r, add) in routes {
            if add {
                k.insert(r);
                model.insert((r.prefix, r.metric), r.via);
            } else {
                k.remove(r.prefix, r.metric);
                model.remove(&(r.prefix, r.metric));
            }
        }
        prop_assert_eq!(k.len(), model.len());
        for a in addrs {
            let addr = IpAddr::from([a, 1, 2, 3]);
            let want = model
                .iter()
                .filter(|((p, _), _)| Prefix::new(addr, p.prefix_len()) == Some(*p))
                .max_by(|((p, m), _), ((q, n), _)| p.prefix_len().cmp(&q.prefix_len()).then(n.cmp(m)))
                .map(|((p, m), v)| (*p, *m, *v));
            prop_assert_eq!(k.lookup_kernel(addr), want, "{}", addr);
        }
    }
}

/// One input to a RIB in the index property.
#[derive(Clone, Debug)]
enum Input {
    /// Peer `peer` announces `prefix` with next hop `nh` and an `AS_PATH` of
    /// `len` hops after its own.
    Announce {
        peer: usize,
        prefix: u8,
        nh: usize,
        len: usize,
    },
    Withdraw {
        peer: usize,
        prefix: u8,
    },
    /// Peer `peer` goes down and comes back up.
    Bounce(usize),
    /// The kernel route `route` of [`kernel_routes`] is added, or removed;
    /// past them, the address of [`OURS`].
    Kernel {
        route: usize,
        add: bool,
    },
    /// The whole table read again: the routes, then the addresses, set in
    /// the mask.
    Table(u8),
    /// Import policy sets the next hop to the session's local address, or
    /// leaves it, from now on.
    SelfPolicy(bool),
    /// How many routes the FIB gets.
    Multipath(Multipath),
    /// Where the interior costs come from.
    IgpCost(IgpCost),
}

const NEXT_HOPS: [&str; 5] = [
    "10.0.0.7",
    "192.0.2.1",
    "192.0.2.130",
    "198.51.100.1",
    "203.0.113.1",
];

/// Next hops that may become addresses of this host.
const OURS: [&str; 2] = ["10.0.0.7", "192.0.2.1"];

/// The routes and addresses `has` says there are, by index.
fn kernel_state(has: impl Fn(usize) -> bool) -> KernelUpdate {
    let routes = kernel_routes();
    let ours: Vec<IpAddr> = (0..OURS.len())
        .filter(|i| has(routes.len() + i))
        .map(|i| ip(OURS[i]))
        .collect();
    let routes: Vec<_> = (0..routes.len())
        .filter(|i| has(*i))
        .map(|i| routes[i])
        .collect();
    table_with(&routes, &ours)
}

fn kernel_routes() -> Vec<KernelRoute> {
    vec![
        connected("10.0.0.0/24", 2),
        via("192.0.2.0/24", "10.0.0.9", 2, 0),
        via("192.0.2.0/24", "10.0.0.8", 3, 5),
        blackhole("192.0.2.128/25"),
        via("198.51.100.0/24", "10.0.0.9", 3, 0),
        via("192.0.2.0/23", "10.0.0.6", 2, 0),
    ]
}

fn igp_cost(on: bool) -> IgpCost {
    if on {
        IgpCost::KernelMetric
    } else {
        IgpCost::Off
    }
}

fn input() -> impl Strategy<Value = Input> {
    prop_oneof![
        4 => (0usize..3, 0u8..4, 0usize..NEXT_HOPS.len(), 0usize..3)
            .prop_map(|(peer, prefix, nh, len)| Input::Announce { peer, prefix, nh, len }),
        2 => (0usize..3, 0u8..4).prop_map(|(peer, prefix)| Input::Withdraw { peer, prefix }),
        1 => (0usize..3).prop_map(Input::Bounce),
        3 => (0usize..8, any::<bool>()).prop_map(|(route, add)| Input::Kernel { route, add }),
        1 => any::<u8>().prop_map(Input::Table),
        1 => any::<bool>().prop_map(Input::SelfPolicy),
        1 => any::<bool>().prop_map(|on| Input::IgpCost(igp_cost(on))),
        1 => (1u8..4, 1u8..4, any::<bool>()).prop_map(|(external, internal, relax)| {
            Input::Multipath(Multipath { external, internal, relax })
        }),
    ]
}

/// Import policy that sets the next hop to the session's local address
/// when `on`.
struct MaybeSelf(bool);

impl Policies for MaybeSelf {
    fn import(
        &self,
        peer: &PeerInfo,
        f: AddressFamily,
        p: Prefix,
        a: &AttrSet,
        r: RovState,
    ) -> Imported {
        if self.0 {
            NextHopSelf.import(peer, f, p, a, r)
        } else {
            Verdict::Accept.into()
        }
    }

    fn export(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> Verdict {
        Verdict::Accept
    }
}

fn index_peers() -> Vec<PeerInfo> {
    // The second is a hop away and held to it (RFC 4271 §6.3 b)).
    let mut near = peer("10.0.0.2", 65_002, 2);
    near.options.on_link_next_hops = true;
    vec![
        peer("10.0.0.1", 65_001, 1),
        near,
        peer("10.0.0.3", 65_000, 3),
    ]
}

fn index_prefix(i: u8) -> String {
    format!("100.64.{i}.0/24")
}

/// What a RIB ends with: every route with its peer, next hop and why it
/// is held, and the FIB's routes.
type Ending = (
    Vec<(Prefix, IpAddr, IpAddr, Option<Held>)>,
    Vec<(Prefix, Hops)>,
);

/// What a RIB holds after `inputs`: every route with its peer, next hop
/// and why it is held, and the FIB's routes; checking the index after
/// every input, and that the FIB changes chain.
fn run_inputs(inputs: &[Input], first: Option<KernelUpdate>) -> Ending {
    let infos = index_peers();
    let t = Instant::now();
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(MaybeSelf(false)));
    let mut given: BTreeMap<Prefix, Hops> = BTreeMap::new();
    let mut follow = |out: Vec<Output>| {
        for o in out {
            if let Output::Fib(c) = o {
                assert_eq!(c.previous, given.get(&c.prefix).cloned(), "{c:?}");
                match c.next_hop {
                    Some(h) => given.insert(c.prefix, h),
                    None => given.remove(&c.prefix),
                };
            }
        }
    };
    if let Some(table) = first {
        follow(outputs(|o| rib.kernel(table, t, o)));
    }
    for info in &infos {
        follow(outputs(|o| rib.peer_up(info.clone(), t, o)));
    }
    let routes = kernel_routes();
    for input in inputs {
        let out = match input {
            Input::Announce {
                peer,
                prefix,
                nh,
                len,
            } => {
                let info = &infos[*peer];
                let mut path = vec![info.remote_as.0];
                if info.kind == PeerKind::Internal {
                    path.clear();
                }
                path.extend((0..*len).map(|i| 64_500 + u32::try_from(i).unwrap()));
                let a = attrs(&path, NEXT_HOPS[*nh]);
                outputs(|o| rib.update(info.addr, &announce(&[&index_prefix(*prefix)], &a), t, o))
            }
            Input::Withdraw { peer, prefix } => outputs(|o| {
                rib.update(
                    infos[*peer].addr,
                    &withdraw(&[&index_prefix(*prefix)]),
                    t,
                    o,
                );
            }),
            Input::Bounce(peer) => {
                let mut out = outputs(|o| rib.peer_down(infos[*peer].addr, t, o));
                out.extend(outputs(|o| rib.peer_up(infos[*peer].clone(), t, o)));
                out
            }
            Input::Kernel { route, add } => {
                let c = match routes.get(*route) {
                    Some(r) if *add => KernelChange::Route(*r),
                    Some(r) => KernelChange::Gone {
                        prefix: r.prefix,
                        metric: r.metric,
                    },
                    None if *add => KernelChange::Address(ip(OURS[route - routes.len()])),
                    None => KernelChange::AddressGone(ip(OURS[route - routes.len()])),
                };
                let changes = with_networks(&rib, &[c]);
                outputs(|o| rib.kernel(KernelUpdate::Changes(changes), t, o))
            }
            Input::Table(mask) => {
                let table = kernel_state(|i| mask & (1 << i) != 0);
                outputs(|o| rib.kernel(table, t, o))
            }
            Input::SelfPolicy(on) => {
                let mut out = Vec::new();
                rib.set_policies(Box::new(MaybeSelf(*on)), &[], t, &mut out);
                let addrs: Vec<IpAddr> = infos.iter().map(|i| i.addr).collect();
                rib.reimport(&addrs, t, &mut out);
                out
            }
            Input::IgpCost(source) => outputs(|o| rib.set_igp_cost(*source, t, o)),
            Input::Multipath(multipath) => outputs(|o| {
                rib.set_multipath(*multipath, o);
            }),
        };
        follow(out);
        rib.check_next_hops();
        rib.check_multipath();
    }
    let fib: Vec<(Prefix, Hops)> = rib.fib_routes().collect();
    assert_eq!(given.into_iter().collect::<Vec<_>>(), fib);
    let mut held = Vec::new();
    for i in 0..4u8 {
        let prefix = p(&index_prefix(i));
        for r in rib.routes(V4, prefix) {
            held.push((prefix, r.peer, r.attrs.next_hop_addr(), r.held));
        }
    }
    held.sort_by_key(|&(prefix, peer, nh, by)| (prefix, peer, nh, by.map(Held::as_str)));
    (held, fib)
}

proptest! {
    /// After any inputs, the index holds exactly the routes' next hops,
    /// each with the routes and destinations that use it, resolved as the
    /// copy of the kernel's table says (`Rib::check_next_hops`, after every
    /// input), and the FIB changes chain up to the FIB's routes.
    #[test]
    fn the_index_is_exactly_the_routes_next_hops(
        inputs in proptest::collection::vec(input(), 0..40),
        start in proptest::option::of(any::<u8>()),
    ) {
        let first = start.map(|mask| kernel_state(|i| mask & (1 << i) != 0));
        run_inputs(&inputs, first);
    }

    /// The Loc-RIB, held reasons and FIB routes are a function of the
    /// Adj-RIBs-In and the kernel's table (AGENTS.md §5's invariant, with
    /// the table): the same announcements and kernel changes, interleaved
    /// in any way, or the final table given first, end the same.
    #[test]
    fn the_loc_rib_is_a_function_of_the_kernel_table(
        announcements in proptest::collection::vec(
            (0usize..3, 0u8..4, 0usize..NEXT_HOPS.len(), 0usize..3), 0..12),
        changes in proptest::collection::vec((0usize..8, any::<bool>()), 0..12),
        order in proptest::collection::vec(any::<bool>(), 24),
        costs in any::<bool>(),
    ) {
        let costs = Input::IgpCost(igp_cost(costs));
        let announce: Vec<Input> = announcements
            .iter()
            .map(|&(peer, prefix, nh, len)| Input::Announce { peer, prefix, nh, len })
            .collect();
        let kernel: Vec<Input> = changes
            .iter()
            .map(|&(route, add)| Input::Kernel { route, add })
            .collect();
        // Routes, then the kernel changes.
        let mut first = announce.clone();
        first.extend(kernel.iter().cloned());
        // The kernel changes, then the routes.
        let mut second = kernel.clone();
        second.extend(announce.iter().cloned());
        // Interleaved as `order` says.
        let (mut a, mut k) = (announce.iter(), kernel.iter());
        let mut mixed = Vec::new();
        for take_announce in order.iter().copied().chain(std::iter::repeat(true)) {
            let next = if take_announce { a.next().or_else(|| k.next()) } else { k.next().or_else(|| a.next()) };
            match next {
                Some(i) => mixed.push(i.clone()),
                None => break,
            }
        }
        // Each starts from an empty table, as bgpfcd gives one before any
        // route comes.
        let empty = || Some(table(&[]));
        // Told of the costs first, or last.
        first.insert(0, costs.clone());
        second.push(costs.clone());
        mixed.insert(mixed.len() / 2, costs.clone());
        let announce: Vec<Input> = [costs].into_iter().chain(announce).collect();
        let a = run_inputs(&first, empty());
        let b = run_inputs(&second, empty());
        let c = run_inputs(&mixed, empty());
        // The final table, given whole before the routes.
        let routes = kernel_routes();
        // Routes with one prefix and metric replace each other: the last
        // added stands, as in the kernel.
        let mut last: BTreeMap<(Prefix, u32), KernelRoute> = BTreeMap::new();
        let mut ours = std::collections::BTreeSet::new();
        for &(route, add) in &changes {
            let Some(&r) = routes.get(route) else {
                let addr = ip(OURS[route - routes.len()]);
                if add {
                    ours.insert(addr);
                } else {
                    ours.remove(&addr);
                }
                continue;
            };
            if add {
                last.insert((r.prefix, r.metric), r);
            } else {
                last.remove(&(r.prefix, r.metric));
            }
        }
        let final_table: Vec<KernelRoute> = last.into_values().collect();
        let ours: Vec<IpAddr> = ours.into_iter().collect();
        let d = run_inputs(&announce, Some(table_with(&final_table, &ours)));
        prop_assert_eq!(&a, &c);
        prop_assert_eq!(&a, &d);
        prop_assert_eq!(&a, &b);
    }
}

#[test]
fn a_destination_another_program_leaves_is_offered_again() {
    // The FIB installs a route only where no route of another program has
    // its destination and metric, and leaves it out while one has; when
    // that route goes, the best route there is offered again, with the
    // hop as new and previous both: installed if it was left out, nothing
    // asked if it is in.
    let mut rib = Rib::new(LOCAL_AS);
    let igp = via("198.51.100.0/24", "10.0.0.9", 2, 20);
    kernel(&mut rib, table(&[connected("10.0.0.0/24", 2), igp]));
    let (e1, _) = two_peers(&mut rib);
    send(&mut rib, &e1, &["198.51.100.0/24"], &[65_001], "10.0.0.1");
    let out = change(
        &mut rib,
        &[
            KernelChange::Gone {
                prefix: igp.prefix,
                metric: 20,
            },
            KernelChange::Gone {
                prefix: p("203.0.113.0/24"),
                metric: 20,
            },
        ],
    );
    let through = hops("10.0.0.1", Some(2));
    assert_eq!(
        out,
        [Output::Fib(FibChange {
            family: V4,
            prefix: igp.prefix,
            next_hop: Some(through.clone()),
            previous: Some(through),
        })]
    );
    // A route that comes changes no place.
    assert_eq!(change(&mut rib, &[KernelChange::Route(igp)]), []);
}

/// One UPDATE that announces, or withdraws, path `id` of 192.0.2.0/24.
fn send_path(rib: &mut Rib, from: &PeerInfo, id: u32, route: Option<(&[u32], &str)>) {
    let path = [("192.0.2.0/24", id)];
    let update = match route {
        Some((as_path, next_hop)) => announce_paths(&path, &attrs(as_path, next_hop)),
        None => withdraw_paths(&path),
    };
    outputs(|o| rib.update(from.addr, &update, now(), o));
    rib.check_next_hops();
}

#[test]
fn each_path_of_a_peer_is_held_for_its_own_next_hop() {
    // RFC 7911 §3 and RFC 4271 §9.1.2: every path is a route of its own,
    // so one whose next hop does not resolve is held, and the others of
    // the same peer and prefix still compete. The next-hop index is
    // checked against a scan after every step.
    let mut rib = Rib::new(LOCAL_AS);
    kernel(&mut rib, table(&[connected("10.0.0.0/24", 2)]));
    let e1 = add_path_peer("10.0.0.1", 65_001, 1);
    outputs(|o| rib.peer_up(e1.clone(), now(), o));
    let ids = |rib: &Rib| -> Vec<(u32, Option<Held>)> {
        rib.routes(V4, p("192.0.2.0/24"))
            .iter()
            .map(|r| (r.path_id.unwrap().0, r.held))
            .collect()
    };
    // The shortest path goes through a next hop nothing resolves; two
    // others share one that resolves.
    send_path(&mut rib, &e1, 1, Some((&[65_001], "10.9.0.1")));
    send_path(&mut rib, &e1, 2, Some((&[65_001, 5], "10.0.0.7")));
    send_path(&mut rib, &e1, 3, Some((&[65_001, 5, 6], "10.0.0.7")));
    assert_eq!(
        ids(&rib),
        vec![(2, None), (3, None), (1, Some(Held::NextHop))]
    );
    // Its next hop resolves: that path alone comes back, and wins.
    change(
        &mut rib,
        &[KernelChange::Route(connected("10.9.0.0/24", 3))],
    );
    assert_eq!(ids(&rib)[0], (1, None));
    assert_eq!(
        rib.fib_routes().collect::<Vec<_>>(),
        vec![(p("192.0.2.0/24"), hops("10.9.0.1", Some(3)))]
    );
    // Withdrawing one of the two that share a next hop leaves the index
    // naming the destination for the other.
    send_path(&mut rib, &e1, 2, None);
    // A path moves to another next hop under the same identifier.
    send_path(&mut rib, &e1, 3, Some((&[65_001, 5], "10.9.0.1")));
    change(
        &mut rib,
        &[KernelChange::Gone {
            prefix: p("10.9.0.0/24"),
            metric: connected("10.9.0.0/24", 3).metric,
        }],
    );
    assert!(ids(&rib).iter().all(|(_, h)| *h == Some(Held::NextHop)));
    assert_eq!(rib.fib_routes().count(), 0);
    // The session ends: every path goes, and the index with them.
    outputs(|o| rib.peer_down(e1.addr, now(), o));
    rib.check_next_hops();
    assert_eq!(rib.attribute_sets(), 0);
}

#[test]
fn a_peer_sent_several_paths_loses_one_whose_next_hop_goes() {
    // RFC 4271 §9.1.2 and RFC 7911 §5: a path other than the best whose
    // next hop stops resolving is withdrawn from a peer that was sent it,
    // though the best path, and so the Loc-RIB, stays as it is.
    let mut rib = Rib::new(LOCAL_AS);
    let other = connected("10.9.0.0/24", 3);
    kernel(&mut rib, table(&[connected("10.0.0.0/24", 2), other]));
    let (e1, e2) = two_peers(&mut rib);
    let to = path_sender("10.0.0.9", 65_009, 9, PathLimit::All);
    outputs(|o| rib.peer_up(to.clone(), now(), o));
    let dst = p("192.0.2.0/24");
    let (short, long) = ([65_001], [65_002, 5]);
    send(&mut rib, &e1, &["192.0.2.0/24"], &short, "10.0.0.1");
    send(&mut rib, &e2, &["192.0.2.0/24"], &long, "10.9.0.2");
    assert_eq!(rib.sent_paths(to.addr, V4).len(), 2);
    let gone = KernelChange::Gone {
        prefix: other.prefix,
        metric: other.metric,
    };
    let out = change(&mut rib, &[gone]);
    assert_eq!(report(&out).best_changed, 0);
    assert_eq!(wire(&out, &to), vec![Wire::Withdraw(dst, 2)]);
    let out = change(&mut rib, &[KernelChange::Route(other)]);
    assert_eq!(wire(&out, &to), vec![Wire::Announce(dst, 2, long.to_vec())]);
}

/// How `peer`'s route to `prefix` is held, if it is there.
fn held(rib: &Rib, prefix: &str) -> Vec<Option<Held>> {
    rib.routes(V4, p(prefix)).iter().map(|r| r.held).collect()
}

/// RFC 4271 §6.3 a), for the addresses beside the one of the session: the
/// route waits, and is used once the address is another host's.
#[test]
fn a_next_hop_that_is_any_address_of_ours_is_held() {
    let dst = "203.0.113.0/24";
    let lan = connected("10.0.0.0/16", 2);
    let mut rib = Rib::new(LOCAL_AS);
    kernel(&mut rib, table_with(&[lan], &[ip("10.0.7.7")]));
    let (e1, e2) = two_peers(&mut rib);
    let out = send(&mut rib, &e1, &[dst], &[65_001], "10.0.7.7");
    assert_eq!(held(&rib, dst), [Some(Held::NextHop)]);
    assert_eq!((fib(&out).len(), sends(&out, e2.addr).len()), (0, 0));
    let shown = rib.next_hops();
    assert_eq!(shown[0].to_string(), "10.0.7.7 is our own address");
    let out = change(&mut rib, &[KernelChange::AddressGone(ip("10.0.7.7"))]);
    assert_eq!((report(&out).resolved, report(&out).released), (1, 1));
    assert_eq!(fib(&out)[0].next_hop, Some(hops("10.0.7.7", Some(2))));
    assert_eq!(held(&rib, dst), [None]);
    // It comes to us, as in a failover.
    let out = change(&mut rib, &[KernelChange::Address(ip("10.0.7.7"))]);
    assert_eq!((report(&out).unresolved, report(&out).held), (1, 1));
    assert_eq!(fib(&out)[0].next_hop, None);
    // Another address moves nothing.
    assert_eq!(
        change(&mut rib, &[KernelChange::Address(ip("10.0.7.8"))]),
        []
    );
    // An IPv4-mapped IPv6 next hop is the IPv4 address (RFC 4291
    // §2.5.5.2).
    let v6 = Prefix::new(ip("::ffff:10.0.7.7"), 128).unwrap();
    let mut k = NextHops::default();
    k.update(
        crate::nexthop::KernelTable::Own,
        table_with(&[lan], &[ip("10.0.7.7")]),
    );
    assert_eq!(k.report(v6.addr().into()).resolution, Resolution::Ours);
}

/// RFC 4271 §6.3 b): from a neighbor a hop away, its own address or one on a
/// network of ours; whatever resolves from the others.
#[test]
fn a_neighbor_a_hop_away_sends_no_next_hop_behind_a_router() {
    let lan = connected("10.0.0.0/24", 2);
    let other_lan = connected("10.9.0.0/24", 3);
    let far = via("192.0.2.0/24", "10.0.0.9", 2, 20);
    let mut rib = Rib::new(LOCAL_AS);
    kernel(&mut rib, table(&[lan, other_lan, far]));
    let mut near = peer("10.0.0.1", 65_001, 1);
    near.options.on_link_next_hops = true;
    let anywhere = peer("10.0.0.2", 65_002, 2);
    for info in [&near, &anywhere] {
        outputs(|o| rib.peer_up(info.clone(), now(), o));
    }
    let bad = |out: &[Output]| {
        (out.iter())
            .filter(|o| matches!(o, Output::OffLinkNextHop { .. }))
            .count()
    };
    for (i, (next_hop, why)) in [
        // Its own; a third party's on the shared network, as at an
        // exchange; one on another network of ours; one behind a router.
        ("10.0.0.1", None),
        ("10.0.0.5", None),
        ("10.9.0.5", None),
        ("192.0.2.1", Some(Held::OffLink)),
        ("198.51.100.1", Some(Held::NextHop)),
    ]
    .into_iter()
    .enumerate()
    {
        let dst = format!("100.64.{i}.0/24");
        let out = send(&mut rib, &near, &[&dst], &[65_001], next_hop);
        assert_eq!(held(&rib, &dst), [why], "{next_hop}");
        assert_eq!(bad(&out), usize::from(why == Some(Held::OffLink)));
    }
    // The first alone is reported, and all of them are counted.
    let out = send(&mut rib, &near, &["100.64.8.0/24"], &[65_001], "192.0.2.2");
    assert_eq!(bad(&out), 0);
    assert_eq!(rib.peer_stats(near.addr).unwrap().input.off_link, 2);
    let out = send(
        &mut rib,
        &anywhere,
        &["100.64.9.0/24"],
        &[65_002],
        "192.0.2.1",
    );
    assert_eq!((held(&rib, "100.64.9.0/24"), bad(&out)), (vec![None], 0));
    // The network becomes one of ours, and stops being one: the other
    // neighbor's route goes by the new hop, and stays in use.
    let on_link = connected("192.0.2.0/25", 3);
    let out = change(&mut rib, &[KernelChange::Route(on_link)]);
    assert_eq!((report(&out).released, report(&out).moved), (2, 2));
    assert_eq!(held(&rib, "100.64.3.0/24"), [None]);
    let gone = KernelChange::Gone {
        prefix: on_link.prefix,
        metric: 0,
    };
    let out = change(&mut rib, &[gone]);
    assert_eq!((report(&out).held, report(&out).moved), (2, 2));
    assert_eq!(held(&rib, "100.64.3.0/24"), [Some(Held::OffLink)]);
    assert_eq!(held(&rib, "100.64.9.0/24"), [None]);
}

/// RFC 4271 §5.1.3: an internal neighbor is not told of a route through
/// itself.
#[test]
fn a_route_through_a_neighbor_is_not_sent_to_it() {
    let mut rib = Rib::new(LOCAL_AS);
    let e1 = peer("10.0.0.1", 65_001, 1);
    let i2 = peer("10.0.0.2", LOCAL_AS.0, 2);
    let i3 = peer("10.0.0.3", LOCAL_AS.0, 3);
    for info in [&e1, &i2, &i3] {
        outputs(|o| rib.peer_up(info.clone(), now(), o));
    }
    let out = send(&mut rib, &e1, &["192.0.2.0/24"], &[65_001], "10.0.0.2");
    assert_eq!(sends(&out, i2.addr).len(), 0);
    assert_eq!(sends(&out, i3.addr).len(), 1);
}

/// RFC 4271 §9.1.2.2 e), §9.1.2: of two routes from internal peers the one
/// with the nearer exit, and the other as soon as the IGP says so, with no
/// UPDATE.
#[test]
fn the_nearer_exit_wins_and_follows_the_igp() {
    let dst = "203.0.113.0/24";
    let far = |metric| via("192.0.2.1/32", "10.0.0.8", 2, metric);
    let near = via("192.0.2.2/32", "10.0.0.9", 2, 20);
    let mut rib = Rib::new(LOCAL_AS);
    let lan = connected("10.0.0.0/24", 2);
    kernel(&mut rib, table(&[lan, far(30), near]));
    // The lower BGP Identifier has the farther exit.
    let i1 = peer("10.0.0.1", LOCAL_AS.0, 1);
    let i2 = peer("10.0.0.2", LOCAL_AS.0, 2);
    for info in [&i1, &i2] {
        outputs(|o| rib.peer_up(info.clone(), now(), o));
    }
    send(&mut rib, &i1, &[dst], &[65_001], "192.0.2.1");
    send(&mut rib, &i2, &[dst], &[65_002], "192.0.2.2");
    let exit = |rib: &Rib| rib.candidates(V4, p(dst))[0].peer;
    assert_eq!(exit(&rib), i1.addr);
    let out = outputs(|o| rib.set_igp_cost(IgpCost::KernelMetric, now(), o));
    assert_eq!((report(&out).recosted, report(&out).best_changed), (2, 1));
    assert_eq!(fib(&out)[0].next_hop, Some(hops("10.0.0.9", Some(2))));
    assert_eq!(exit(&rib), i2.addr);
    // A cost that leaves the order alone moves no route.
    let metric = |old: u32, new: u32| {
        [
            KernelChange::Gone {
                prefix: far(0).prefix,
                metric: old,
            },
            KernelChange::Route(far(new)),
        ]
    };
    let out = change(&mut rib, &metric(30, 25));
    assert_eq!((report(&out).recosted, report(&out).best_changed), (1, 0));
    assert_eq!(fib(&out), []);
    let out = change(&mut rib, &metric(25, 10));
    assert_eq!((report(&out).recosted, report(&out).best_changed), (1, 1));
    assert_eq!(fib(&out)[0].next_hop, Some(hops("10.0.0.8", Some(2))));
    // Level, the lower identifier has it again; and a directly connected
    // exit costs nothing.
    change(&mut rib, &metric(10, 20));
    assert_eq!(exit(&rib), i1.addr);
    send(&mut rib, &i2, &[dst], &[65_002], "10.0.0.2");
    assert_eq!(exit(&rib), i2.addr);
    outputs(|o| rib.set_igp_cost(IgpCost::Off, now(), o));
    assert_eq!(exit(&rib), i1.addr);
    // The steps before e) come first.
    outputs(|o| rib.set_igp_cost(IgpCost::KernelMetric, now(), o));
    send(&mut rib, &i2, &[dst], &[65_002, 7], "10.0.0.2");
    assert_eq!(exit(&rib), i1.addr);
}

/// Import policy that drops the traffic to `/32`s and tags them, as the
/// policy of `docs/config.md` ("Blackhole") does.
struct DropHosts;

impl Policies for DropHosts {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        prefix: Prefix,
        attrs: &AttrSet,
        _: RovState,
    ) -> Imported {
        let mut a = attrs.unpack();
        if prefix.prefix_len() == 32 {
            a.marks.forward = Forward::Discard;
        }
        Verdict::Modified(a.into()).into()
    }

    fn export(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> Verdict {
        Verdict::Accept
    }
}

/// RFC 7999 §3.3: the traffic to the route is dropped, whatever its next hop
/// is or resolves to, and an internal peer sends its own here.
#[test]
fn a_blackhole_route_needs_no_next_hop_and_is_sent_with_ours() {
    let (host, net) = ("192.0.2.66/32", "192.0.2.0/24");
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(DropHosts));
    rib.set_multipath(
        Multipath {
            external: 4,
            internal: 4,
            relax: true,
        },
        &mut Vec::new(),
    );
    kernel(&mut rib, table(&[]));
    let (e1, e2) = two_peers(&mut rib);
    let inner = peer("10.0.0.3", LOCAL_AS.0, 3);
    outputs(|o| rib.peer_up(inner.clone(), now(), o));
    let out = send(&mut rib, &e1, &[host, net], &[65_001], "198.51.100.1");
    assert_eq!(held(&rib, net), [Some(Held::NextHop)]);
    assert_eq!(held(&rib, host), [None]);
    let changes = fib(&out);
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].next_hop, Some(Hop::DISCARD.into()));
    // It shares its traffic with no other route, better or worse.
    send(&mut rib, &e2, &[host], &[65_002], "10.0.0.2");
    rib.check_multipath();
    let sent = sends(&out, inner.addr);
    let sent = &decode_sent(sent[0], &inner)[0];
    assert_eq!(sent.next_hop(), Some("10.0.0.254".parse().unwrap()));
    // No change of the kernel's table moves it.
    let lan = KernelChange::Route(connected("198.51.100.0/24", 2));
    let out = change(&mut rib, &[lan]);
    assert_eq!(report(&out).released, 1);
    assert_eq!(rib.next_hops()[0].to_string(), "blackhole");
}

/// The same from a neighbor one hop away, whose next hops have to be on a network of ours
/// (RFC 4271 §6.3 b)).
#[test]
fn a_blackhole_route_of_a_neighbor_one_hop_away_is_used() {
    let host = "192.0.2.66/32";
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(DropHosts));
    kernel(&mut rib, table(&[connected("10.0.0.0/24", 2)]));
    let mut e1 = peer("10.0.0.1", 65_001, 1);
    e1.options.on_link_next_hops = true;
    outputs(|o| rib.peer_up(e1.clone(), now(), o));
    let out = send(
        &mut rib,
        &e1,
        &[host, "192.0.2.0/24"],
        &[65_001],
        "10.0.0.1",
    );
    let changes = fib(&out);
    let to = |net: &str| changes.iter().find(|c| c.prefix.to_string() == net);
    assert_eq!(to(host).unwrap().next_hop, Some(Hop::DISCARD.into()));
    assert!(to("192.0.2.0/24").unwrap().next_hop.is_some());
    assert_eq!(held(&rib, host), [None]);
    // Networks that come and go make no difference to it.
    kernel(&mut rib, table(&[]));
    assert_eq!(held(&rib, host), [None]);
}

/// RFC 2545 §3: our link-local address goes with our own next hop to a peer
/// on the network that both are on, and to no other; and a change of it to
/// those that have the old one.
#[test]
fn our_link_local_address_goes_to_peers_on_the_link() {
    let near = PeerInfo {
        advertisement_interval: Duration::ZERO,
        ..peer("2001:db8::2", 65_002, 2)
    };
    let far = PeerInfo {
        advertisement_interval: Duration::ZERO,
        ..peer("2001:db8:9::3", 65_003, 3)
    };
    let from = peer("2001:db8::1", 65_001, 1);
    let ours: Vec<Ipv6Addr> = ["fe80::a", "fe80::b", "fe80::c"]
        .map(|a| a.parse().unwrap())
        .into();
    let mut update = table(&[
        connected("2001:db8::/64", 2),
        via("2001:db8:9::/64", "2001:db8::7", 2, 0),
    ]);
    if let KernelUpdate::Table { link_locals, .. } = &mut update {
        *link_locals = vec![(2, ours[0]), (3, ours[1])];
    }
    let mut rib = Rib::new(LOCAL_AS);
    kernel(&mut rib, update);
    for p in [&from, &near, &far] {
        outputs(|o| rib.peer_up(p.clone(), now(), o));
    }
    let next_hops = |out: &[Output], to: &PeerInfo| -> Vec<NextHop> {
        (decode_sent(
            &sends(out, to.addr)
                .into_iter()
                .flatten()
                .cloned()
                .collect::<Vec<_>>(),
            to,
        )
        .iter())
        .filter_map(|m| m.mp_reach.as_ref().map(|r| r.next_hop))
        .collect()
    };
    let sent = |link_local: Option<Ipv6Addr>| {
        let IpAddr::V6(global) = near.local_addr else {
            unreachable!()
        };
        vec![NextHop::Ipv6 { global, link_local }]
    };
    let mut a = attrs(&[65_001], "2001:db8::1");
    a.next_hop = v6_next_hop("2001:db8::1", "fe80::1");
    let out = outputs(|o| rib.update(from.addr, &announce(&["2001:db8:1::/48"], &a), now(), o));
    assert_eq!(next_hops(&out, &near), sent(Some(ours[0])));
    assert_eq!(next_hops(&out, &far), sent(None));
    // Of the other interface: nothing to anybody.
    let out = change(&mut rib, &[KernelChange::LinkLocal(3, None)]);
    assert_eq!(out, []);
    let out = change(&mut rib, &[KernelChange::LinkLocal(2, Some(ours[2]))]);
    assert_eq!(next_hops(&out, &near), sent(Some(ours[2])));
    assert_eq!(next_hops(&out, &far), []);
    let out = change(&mut rib, &[KernelChange::LinkLocal(2, None)]);
    assert_eq!(next_hops(&out, &near), sent(None));
}

/// Sessions between link-local addresses: the same neighbor address on two
/// links is two neighbors, each with next hops on its own link, which go
/// there and nowhere else, and come and go with the interface.
#[test]
fn link_local_neighbors_are_told_apart_by_their_link() {
    let on = |a: &str, i: &str| bgpfc_wire::scope::parse(&format!("{a}%{i}")).unwrap();
    let peer = |i: &str, asn: u32| PeerInfo {
        advertisement_interval: Duration::ZERO,
        addr: on("fe80::2", i),
        local_addr: on("fe80::1", i),
        extended_next_hop: vec![V4],
        ..peer("2001:db8::9", asn, asn)
    };
    let (east, west) = (peer("eth0", 65_001), peer("eth1", 65_002));
    let inside = super::peer("10.0.0.9", LOCAL_AS.0, 9);
    let mut rib = Rib::new(LOCAL_AS);
    kernel(&mut rib, table(&[]));
    for p in [&east, &west, &inside] {
        outputs(|o| rib.peer_up(p.clone(), now(), o));
    }
    // What FRR sends, what BIRD does, and a global address beside it that is
    // on no network of ours.
    let bare: Ipv6Addr = "fe80::2".parse().unwrap();
    let forms = [
        ("fe80::2", true),
        ("::", true),
        ("fe80::2", false),
        ("2001:db8:77::2", true),
    ];
    for (global, both) in forms {
        let mut a = attrs(&[65_001], "10.0.0.1");
        a.next_hop = NextHop::Ipv6 {
            global: global.parse().unwrap(),
            link_local: both.then_some(bare),
        };
        let mut out = Vec::new();
        for prefix in ["2001:db8:1::/48", "203.0.113.0/24"] {
            out.extend(outputs(|o| {
                rib.update(east.addr, &announce(&[prefix], &a), now(), o);
            }));
        }
        let installed: Vec<_> = fib(&out).into_iter().map(|f| f.next_hop).collect();
        assert_eq!(
            installed,
            vec![Some(hops("fe80::2", Some(2))); 2],
            "{global}"
        );
        // Our own link-local address on the other link, in both places.
        let sent = decode_link_local(&out, &west);
        let ours: Ipv6Addr = "fe80::1".parse().unwrap();
        let next_hop = NextHop::Ipv6 {
            global: ours,
            link_local: Some(ours),
        };
        assert_eq!(sent, vec![next_hop; sent.len()]);
        assert!(!sent.is_empty(), "{global}");
        // An internal peer elsewhere could do nothing with it: it is told of us, where we
        // have an address for the family on its session.
        let inward: Vec<_> = (sends(&out, inside.addr).into_iter())
            .flat_map(|m| decode_sent(m, &inside))
            .map(|m| (m.nlri.clone(), m.next_hop(), m.mp_reach.is_none()))
            .collect();
        let IpAddr::V4(us) = inside.local_addr else {
            unreachable!()
        };
        assert_eq!(inward, [(vec![p("203.0.113.0/24")], Some(us), true)]);
        outputs(|o| {
            for prefix in ["2001:db8:1::/48", "203.0.113.0/24"] {
                rib.update(east.addr, &withdraw(&[prefix]), now(), o);
            }
        });
    }
    // The interface goes, and is back under another index.
    let mut a = attrs(&[65_001], "10.0.0.1");
    a.next_hop = NextHop::Ipv6 {
        global: bare,
        link_local: None,
    };
    outputs(|o| rib.update(east.addr, &announce(&["2001:db8:1::/48"], &a), now(), o));
    let out = change(&mut rib, &[KernelChange::LinkGone(2)]);
    assert_eq!(fib(&out)[0].next_hop, None);
    let name = "eth0".to_owned();
    let out = change(&mut rib, &[KernelChange::Link { index: 7, name }]);
    assert_eq!(fib(&out)[0].next_hop, Some(hops("fe80::2", Some(7))));
}

/// The next hops that `out` sends `to`, on a session between link-local
/// addresses.
pub(super) fn decode_link_local(out: &[Output], to: &PeerInfo) -> Vec<NextHop> {
    let ctx = DecodeContext {
        local_pref: bgpfc_wire::update::ExternalLocalPref::Discarded,
        signed_paths: bgpfc_wire::bgpsec::SignedFamilies::NONE,
        confederation: bgpfc_wire::update::Confederation::Outside,
        next_hops: bgpfc_wire::update::NextHops::LinkLocal,
        four_octet_as: true,
        peer: to.kind,
        allow_as_set: false,
        extended_next_hop: true,
        add_path: bgpfc_wire::update::AddPathFamilies::NONE,
    };
    let messages = sends(out, to.addr).into_iter().flatten();
    let decoded = messages.map(|m| UpdateMessage::decode(&m[HEADER_LEN..], &ctx).unwrap());
    (decoded.filter_map(|d| {
        assert_eq!(d.treated_as_withdraw, None);
        d.message.mp_reach.map(|r| r.next_hop)
    }))
    .collect()
}

/// RFC 4271 §6.3 b): the next hop of a neighbor one hop away is on a network that an interface
/// has an address in, and is a host's. A route to an interface alone makes no such network.
#[test]
fn a_neighbor_one_hop_away_sends_hosts_on_our_networks() {
    let mut near = super::peer("10.0.0.1", 65_001, 1);
    near.options.on_link_next_hops = true;
    let far = super::peer("10.1.0.9", 65_009, 9);
    let mut rib = Rib::new(LOCAL_AS);
    let own = [
        connected("10.0.0.0/24", 2),
        connected("10.0.1.0/31", 2),
        connected("10.0.2.0/24", 2),
        connected("10.0.2.0/25", 3),
    ];
    let mut all = own.to_vec();
    all.push(connected("10.7.0.0/24", 2));
    let mut update = table(&all);
    if let KernelUpdate::Table { networks: n, .. } = &mut update {
        *n = networks(&own);
    }
    kernel(&mut rib, update);
    for p in [&near, &far] {
        outputs(|o| rib.peer_up(p.clone(), now(), o));
    }
    let mut held = |from: &PeerInfo, next_hop: &str| {
        let a = attrs(&[from.remote_as.0], next_hop);
        outputs(|o| rib.update(from.addr, &announce(&["192.0.2.0/24"], &a), now(), o));
        rib.check_next_hops();
        let routes = rib.routes(V4, p("192.0.2.0/24"));
        routes.iter().find(|r| r.peer == from.addr).unwrap().held
    };
    for (next_hop, near_by) in [
        ("10.0.0.9", None),
        ("10.0.0.0", Some(Held::OffLink)),
        ("10.0.0.255", Some(Held::OffLink)),
        ("10.0.1.0", None),
        ("10.0.1.1", None),
        // Of one network on another interface, where it is a host's.
        ("10.0.2.127", None),
        ("10.7.0.9", Some(Held::OffLink)),
    ] {
        assert_eq!(held(&near, next_hop), near_by, "{next_hop}");
        // NOTE(interop): one that may be anywhere is only resolved, as in BIRD.
        assert_eq!(held(&far, next_hop), None, "{next_hop}");
    }
    // The interface gets an address there, and loses it.
    assert_eq!(held(&near, "10.7.0.9"), Some(Held::OffLink));
    let now_on = |all: &[KernelRoute]| {
        let change = KernelChange::Networks(networks(all));
        KernelUpdate::Changes(vec![change])
    };
    for (on, how) in [(&all[..], None), (&own[..], Some(Held::OffLink))] {
        kernel(&mut rib, now_on(on));
        let routes = rib.routes(V4, p("192.0.2.0/24"));
        assert_eq!(
            routes.iter().find(|r| r.peer == near.addr).unwrap().held,
            how
        );
    }
}

/// A next hop that much of the table goes through has no list of its destinations, and one that
/// few go through again gets it back with the first change of its way.
#[test]
fn a_next_hop_of_many_has_no_list_of_them() {
    let mut rib = Rib::new(LOCAL_AS);
    let near = [
        connected("10.0.0.0/24", 2),
        via("10.9.0.0/16", "10.0.0.8", 2, 5),
    ];
    kernel(&mut rib, table(&near));
    let (e1, _) = two_peers(&mut rib);
    let nets: Vec<String> = (0..64).map(|n| format!("20.0.{n}.0/24")).collect();
    let give = |rib: &mut Rib, some: &[String], hop: &str| {
        let some: Vec<&str> = some.iter().map(String::as_str).collect();
        let u = announce(&some, &attrs(&[65_001], hop));
        outputs(|o| rib.update(e1.addr, &u, now(), o));
        rib.check_next_hops();
    };
    let is_listed = |rib: &Rib, hop: &str| rib.s.nexthops.is_listed(ip(hop).into());
    give(&mut rib, &nets, "10.9.0.1");
    give(&mut rib, &nets[..4], "10.9.0.2");
    assert!(!is_listed(&rib, "10.9.0.1") && is_listed(&rib, "10.9.0.2"));
    let move_to = |rib: &mut Rib, gateway: &str| {
        let out = change(
            rib,
            &[KernelChange::Route(via("10.9.0.0/16", gateway, 2, 5))],
        );
        let of: Vec<Prefix> = fib(&out).iter().map(|c| c.prefix).collect();
        assert!(
            fib(&out)
                .iter()
                .all(|c| c.next_hop == Some(hops(gateway, Some(2))))
        );
        of
    };
    let all: Vec<Prefix> = nets.iter().map(|n| p(n)).collect();
    assert_eq!(move_to(&mut rib, "10.0.0.7"), all);
    assert!(!is_listed(&rib, "10.9.0.1"));
    // Most of them go elsewhere.
    give(&mut rib, &nets[6..], "10.0.0.1");
    assert!(!is_listed(&rib, "10.9.0.1") && !is_listed(&rib, "10.0.0.1"));
    assert_eq!(move_to(&mut rib, "10.0.0.6"), all[..6]);
    assert!(is_listed(&rib, "10.9.0.1") && !is_listed(&rib, "10.0.0.1"));
    assert_eq!(move_to(&mut rib, "10.0.0.5"), all[..6]);
}
