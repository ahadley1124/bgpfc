//! Routes of our own (RFC 4271 §9.4, §9.2.1.2; RFC 8481 §4).

use std::assert_matches;
use std::collections::BTreeMap;

use bgpfc_rpki::Enforcement;
use proptest::prelude::*;

use super::nexthop::{all, connected, table, vrps};
use super::*;
use crate::igp::Told;
use crate::local::{Learned, ORIGINATION_INTERVAL, Way};
use crate::nexthop::{
    Fault, Hop, IgpCost, KernelChange, KernelRoute, KernelUpdate, OnLink, Resolution, Via,
};
use crate::{LocalSource, Network, Origination, Verdict};

/// `rtm_protocol` of OSPF routes, and of static ones.
const OSPF: u8 = 188;
const STATIC: u8 = 4;

fn network(prefix: &str) -> (Prefix, Network) {
    (p(prefix), Network::default())
}

fn networks(all: impl IntoIterator<Item = (Prefix, Network)>) -> Origination {
    Origination {
        marks: crate::OwnMarks::default(),
        aggregates: BTreeMap::new(),
        networks: all.into_iter().collect(),
        protocols: Vec::new(),
        further: BTreeMap::new(),
        objects: Vec::new(),
    }
}

fn route(prefix: &str, metric: u32, protocol: u8) -> KernelRoute {
    KernelRoute {
        is_shared: false,
        prefix: p(prefix),
        metric,
        via: Via::Unicast {
            gateway: Some(ip("10.0.0.9")),
            oif: 2,
            onlink: false,
            labels: bgpfc_wire::encap::Stack::default(),
        },
        protocol,
    }
}

/// A RIB with an external and an internal neighbor, neither paced.
fn rib() -> (Rib, PeerInfo, PeerInfo) {
    let mut rib = Rib::new(LOCAL_AS);
    outputs(|o| rib.kernel(table(&[connected("10.0.0.0/24", 2)]), now(), o));
    let mut e1 = peer("10.0.0.1", 65_001, 1);
    let mut i2 = peer("10.0.0.2", LOCAL_AS.0, 2);
    for info in [&mut e1, &mut i2] {
        info.advertisement_interval = Duration::ZERO;
        outputs(|o| rib.peer_up(info.clone(), now(), o));
    }
    (rib, e1, i2)
}

/// The prefixes sent to `to` in `out`, and those withdrawn.
fn told(out: &[Output], to: &PeerInfo) -> (Vec<Prefix>, Vec<Prefix>) {
    let (mut sent, mut withdrawn) = (Vec::new(), Vec::new());
    for messages in sends(out, to.addr) {
        for m in decode_sent(messages, to) {
            sent.extend(m.nlri);
            withdrawn.extend(m.withdrawn);
        }
    }
    sent.sort_unstable();
    withdrawn.sort_unstable();
    (sent, withdrawn)
}

/// RFC 4271 §5.1.2, §5.1.3: with our AS alone to an external neighbor, with
/// no AS to an internal one, and with our address to both. Nothing is
/// installed but a route that drops, where asked for.
#[test]
fn a_network_is_announced_as_ours() {
    let (mut rib, e1, i2) = rib();
    let mut drops = network("192.0.2.0/24");
    drops.1.discard = true;
    drops.1.communities = vec![Community(0xfde8_0001)];
    let own = networks([drops, network("198.51.100.0/24")]);
    let out = outputs(|o| rib.set_origination(own.clone(), now(), o));
    for (to, path) in [(&e1, vec![LOCAL_AS]), (&i2, vec![])] {
        let messages: Vec<_> = (sends(&out, to.addr).into_iter())
            .flat_map(|m| decode_sent(m, to))
            .collect();
        assert_eq!(messages.len(), 2);
        for m in &messages {
            let a = PathAttrs::from_update(m, NextHop::Ipv4(m.next_hop().unwrap()));
            assert_eq!(a.as_path.asns().collect::<Vec<_>>(), path);
            assert_eq!(a.next_hop_addr(), to.local_addr);
            assert_eq!(a.origin, Origin::Igp);
            let tagged = m.nlri == [p("192.0.2.0/24")];
            assert_eq!(a.has_community(Community(0xfde8_0001)), tagged);
        }
    }
    let f = fib(&out);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].next_hop, Some(Hop::DISCARD.into()));
    // They are nobody's in the lists of neighbors, and no next hop of
    // theirs shows but where the traffic is dropped.
    assert_eq!(rib.peers().count(), 2);
    assert_eq!(rib.next_hops().len(), 1);
    // Said again, nothing.
    assert_eq!(outputs(|o| rib.set_origination(own, now(), o)), []);
    // Gone from the configuration: withdrawn at once.
    let out = outputs(|o| rib.set_origination(Origination::default(), now(), o));
    let both = vec![p("192.0.2.0/24"), p("198.51.100.0/24")];
    assert_eq!(told(&out, &e1), (vec![], both.clone()));
    assert_eq!(told(&out, &i2), (vec![], both));
    assert_eq!(fib(&out)[0].next_hop, None);
    assert_eq!(rib.loc_rib(V4).count(), 0);
}

/// RFC 4271 §9.4: ours wins, whatever a neighbor says, and the FIB gives up
/// the learned route; with ours gone that one is used again.
#[test]
fn our_own_route_wins_over_any_learned_one() {
    let (mut rib, e1, _) = rib();
    let mut a = attrs(&[65_001], "10.0.0.1");
    a.local_pref = Some(u32::MAX);
    let learned = |rib: &mut Rib| {
        outputs(|o| rib.update(e1.addr, &announce(&["192.0.2.0/24"], &a), now(), o))
    };
    let out = learned(&mut rib);
    let through = fib(&out)[0].next_hop.clone();
    assert!(through.is_some());
    let own = networks([network("192.0.2.0/24")]);
    let out = outputs(|o| rib.set_origination(own, now(), o));
    let f = fib(&out);
    assert_eq!(
        (f[0].previous.clone(), f[0].next_hop.clone()),
        (through.clone(), None)
    );
    let best = &rib.candidates(V4, p("192.0.2.0/24"))[0];
    assert_eq!(LocalSource::of(best.peer), Some(LocalSource::Originated));
    // The learned one changes: nothing to do.
    a.med = Some(7);
    let update = announce(&["192.0.2.0/24"], &a);
    let out = outputs(|o| rib.update(e1.addr, &update, now(), o));
    assert_eq!(fib(&out), []);
    let out = outputs(|o| rib.set_origination(Origination::default(), now(), o));
    assert_eq!(fib(&out)[0].next_hop, through);
}

/// RFC 8481 §4: validated with our AS as the origin, but announced whatever
/// that says, under `drop-invalid` and `startup hold` too.
#[test]
fn our_own_routes_are_validated_and_never_held() {
    let (mut rib, e1, _) = rib();
    rib.set_enforcement(Enforcement::DropInvalid, now(), &mut Vec::new());
    rib.set_startup(crate::Startup::Hold, now(), &mut Vec::new());
    let nets = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"];
    let own = networks(nets.map(network));
    let out = outputs(|o| rib.set_origination(own.clone(), now(), o));
    assert_eq!(told(&out, &e1).0.len(), 3);
    // Ours, somebody else's, and nobody's.
    let change = all(vrps(&[(nets[0], 24, LOCAL_AS.0), (nets[1], 24, 7)]));
    let out = outputs(|o| rib.validation_changed(change, now(), o));
    assert_eq!(told(&out, &e1), (vec![], vec![]));
    let states: Vec<RovState> = (nets.iter())
        .map(|n| rib.candidates(V4, p(n))[0].rov)
        .collect();
    assert_eq!(
        states,
        [RovState::Valid, RovState::Invalid, RovState::NotFound]
    );
    // Said again, the Invalid one is logged.
    let out = outputs(|o| rib.set_origination(own, now(), o));
    let bad: Vec<Prefix> = (out.iter())
        .filter_map(|o| match o {
            Output::OwnRouteInvalid { prefix, .. } => Some(*prefix),
            _ => None,
        })
        .collect();
    assert_eq!(bad, [p(nets[1])]);
}

/// `if-route`: while the kernel has a route to the network or to one that
/// covers it, and RFC 4271 §9.2.1.2: back again only after the interval.
#[test]
fn a_network_follows_the_kernels_route_and_is_paced() {
    let (mut rib, e1, _) = rib();
    let mut n = network("192.0.2.0/25");
    n.1.if_route = true;
    let t = now();
    let own = networks([n]);
    assert_eq!(outputs(|o| rib.set_origination(own, t, o)), []);
    let come = KernelUpdate::Changes(vec![KernelChange::Route(route("192.0.2.0/24", 20, OSPF))]);
    let go = KernelUpdate::Changes(vec![KernelChange::Gone {
        prefix: p("192.0.2.0/24"),
        metric: 20,
    }]);
    let net = vec![p("192.0.2.0/25")];
    let out = outputs(|o| rib.kernel(come.clone(), t, o));
    assert_eq!(told(&out, &e1), (net.clone(), vec![]));
    let second = Duration::from_secs(1);
    let out = outputs(|o| rib.kernel(go.clone(), t + second, o));
    assert_eq!(told(&out, &e1), (vec![], net.clone()));
    // Within the interval of the announcement it waits, and one that comes
    // and goes meanwhile is no news.
    assert_eq!(outputs(|o| rib.kernel(come.clone(), t + 2 * second, o)), []);
    assert_eq!(rib.next_deadline(), Some(t + ORIGINATION_INTERVAL));
    assert_eq!(outputs(|o| rib.kernel(go, t + 3 * second, o)), []);
    assert_eq!(rib.next_deadline(), None);
    assert_eq!(outputs(|o| rib.kernel(come, t + 4 * second, o)), []);
    assert_eq!(outputs(|o| rib.flush(t + 14 * second, o)), []);
    let out = outputs(|o| rib.flush(t + ORIGINATION_INTERVAL, o));
    assert_eq!(told(&out, &e1), (net, vec![]));
}

/// Takes OSPF's more specific routes alone, without their metric.
struct Longer;

impl crate::Policies for Longer {
    fn import(
        &self,
        peer: &PeerInfo,
        _: AddressFamily,
        prefix: Prefix,
        attrs: &AttrSet,
        _: RovState,
    ) -> crate::Imported {
        assert_eq!(LocalSource::of(peer.addr), Some(LocalSource::Redistributed));
        if prefix.prefix_len() < 24 {
            return Verdict::Reject.into();
        }
        let mut a = attrs.unpack();
        a.med = None;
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

/// The kernel's routes of the protocols asked for, each with its metric as
/// the MED unless policy says otherwise; not what is of this link or host
/// alone, and not the routes of others.
#[test]
fn the_kernels_routes_are_redistributed() {
    let (mut rib, e1, i2) = rib();
    let update = KernelUpdate::Changes(
        [
            route("192.0.2.0/24", 30, OSPF),
            route("198.51.0.0/16", 40, OSPF),
            route("203.0.113.0/24", 0, STATIC),
            route("224.0.0.0/8", 0, OSPF),
            route("127.1.0.0/16", 0, OSPF),
            route("fe80::/64", 0, OSPF),
        ]
        .map(KernelChange::Route)
        .into(),
    );
    assert_eq!(outputs(|o| rib.kernel(update, now(), o)), []);
    let ospf = Origination {
        marks: crate::OwnMarks::default(),
        aggregates: BTreeMap::new(),
        networks: BTreeMap::new(),
        protocols: vec![OSPF],
        further: BTreeMap::new(),
        objects: Vec::new(),
    };
    let out = outputs(|o| rib.set_origination(ospf.clone(), now(), o));
    assert_eq!(fib(&out), []);
    let both = vec![p("192.0.2.0/24"), p("198.51.0.0/16")];
    assert_eq!(told(&out, &e1), (both, vec![]));
    for to in [&e1, &i2] {
        for m in sends(&out, to.addr)
            .into_iter()
            .flat_map(|m| decode_sent(m, to))
        {
            let a = PathAttrs::from_update(&m, NextHop::Ipv4(m.next_hop().unwrap()));
            assert_eq!(a.origin, Origin::Incomplete);
            let metric = if m.nlri == [p("192.0.2.0/24")] {
                30
            } else {
                40
            };
            assert_eq!(a.med, Some(metric), "{:?} to {}", m.nlri, to.addr);
        }
    }
    // A static route of a lower metric is the one the kernel uses there.
    let better = KernelChange::Route(route("192.0.2.0/24", 5, STATIC));
    let out = outputs(|o| rib.kernel(KernelUpdate::Changes(vec![better]), now(), o));
    assert_eq!(told(&out, &e1), (vec![], vec![p("192.0.2.0/24")]));
    // A policy that takes some of them, and the table read again.
    outputs(|o| rib.set_policies(Box::new(Longer), &[], now(), o));
    let later = now() + ORIGINATION_INTERVAL;
    let out = outputs(|o| rib.set_origination(ospf, later, o));
    assert_eq!(told(&out, &e1), (vec![], vec![p("198.51.0.0/16")]));
    let again = table(&[route("192.0.2.0/24", 30, OSPF)]);
    let out = outputs(|o| rib.kernel(again, later, o));
    assert_eq!(told(&out, &e1), (vec![p("192.0.2.0/24")], vec![]));
    let messages = decode_sent(sends(&out, e1.addr)[0], &e1);
    let a = PathAttrs::from_update(&messages[0], NextHop::Ipv4("10.0.0.254".parse().unwrap()));
    assert_eq!(a.med, None);
    let out = outputs(|o| rib.set_origination(Origination::default(), later, o));
    assert_eq!(told(&out, &e1), (vec![], vec![p("192.0.2.0/24")]));
}

proptest! {
    /// However the kernel's routes and the configuration change, once the
    /// intervals are over the neighbors have exactly what the two say, as if
    /// the last of each had been the first.
    #[test]
    fn what_is_announced_is_what_the_kernel_and_the_file_say(
        steps in proptest::collection::vec(
            (0usize..5, 0usize..3, any::<bool>(), 0u64..20), 0..30),
    ) {
        let (mut rib, e1, _) = rib();
        let mut t = now();
        let nets = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"];
        let mut own = Origination::default();
        let mut kernel: BTreeMap<Prefix, KernelRoute> = BTreeMap::new();
        let mut has = std::collections::BTreeSet::new();
        let mut follow = |out: &[Output]| {
            for messages in sends(out, e1.addr) {
                for m in decode_sent(messages, &e1) {
                    for p in &m.withdrawn {
                        has.remove(p);
                    }
                    has.extend(m.nlri);
                }
            }
            has.clone()
        };
        for (what, i, on, wait) in steps {
            t += Duration::from_secs(wait);
            follow(&outputs(|o| rib.flush(t, o)));
            let prefix = p(nets[i]);
            let out = match what {
                0 | 1 => {
                    let change = if on {
                        let r = route(nets[i], 20, [OSPF, STATIC][what]);
                        kernel.insert(prefix, r);
                        KernelChange::Route(r)
                    } else {
                        kernel.remove(&prefix);
                        KernelChange::Gone { prefix, metric: 20 }
                    };
                    outputs(|o| rib.kernel(KernelUpdate::Changes(vec![change]), t, o))
                }
                2 => {
                    if on {
                        own.networks.insert(prefix, Network { if_route: wait % 2 == 0, ..Network::default() });
                    } else {
                        own.networks.remove(&prefix);
                    }
                    outputs(|o| rib.set_origination(own.clone(), t, o))
                }
                3 => {
                    own.protocols = if on { vec![OSPF] } else { Vec::new() };
                    outputs(|o| rib.set_origination(own.clone(), t, o))
                }
                _ => {
                    let mut all: Vec<_> = kernel.values().copied().collect();
                    all.push(connected("10.0.0.0/24", 2));
                    outputs(|o| rib.kernel(table(&all), t, o))
                }
            };
            follow(&out);
            rib.check_next_hops();
        }
        t += ORIGINATION_INTERVAL;
        let end = follow(&outputs(|o| rib.flush(t, o)));
        prop_assert_eq!(rib.next_deadline(), None);
        let want: std::collections::BTreeSet<Prefix> = nets.iter().map(|n| p(n)).filter(|n| {
            let network = own.networks.get(n).is_some_and(|w| !w.if_route || kernel.contains_key(n));
            let route = kernel.get(n).is_some_and(|r| own.protocols.contains(&r.protocol));
            network || route
        }).collect();
        prop_assert_eq!(end, want);
    }
}

fn way(prefix: &str, way: Way) -> (Prefix, Network) {
    let n = Network {
        way: Some(way),
        ..Network::default()
    };
    (p(prefix), n)
}

/// Where the routes in use go, as the kernel is told.
fn installed(rib: &Rib) -> BTreeMap<Prefix, Hop> {
    let one = |(p, hops)| match hops {
        crate::Hops::One(hop) => (p, hop),
        crate::Hops::Several(_) => panic!("one path each"),
    };
    rib.fib_routes_of(V4).map(one).collect()
}

/// The network of an interface may come from two of the file's protocols at once: with the address
/// of the interface, and with the route that the kernel has for it.
#[test]
fn a_network_is_announced_for_the_interface_and_for_the_kernels_route() {
    let (mut rib, ..) = rib();
    outputs(|o| rib.set_policies(Box::new(Direct), &[], now(), o));
    let marks = crate::OwnMarks {
        protocol: Some(5),
        metric: Some(6),
        sources: vec![(bgpfc_wire::types::Afi::Ipv6, 2, 8), (V4.afi, 2, 9)],
    };
    let own = Origination {
        marks,
        protocols: vec![2, 4],
        ..Origination::default()
    };
    outputs(|o| rib.set_origination(own, now(), o));
    let network = OnLink {
        prefix: p("10.0.0.0/24"),
        index: 2,
        addr: ip("10.0.0.1"),
    };
    let on = |all: Vec<OnLink>| KernelUpdate::Changes(vec![KernelChange::Networks(all)]);
    outputs(|o| rib.kernel(on(vec![network]), now(), o));
    let there = |rib: &Rib| {
        let all = rib.own_routes().filter(|r| r.0 == p("10.0.0.0/24"));
        let one = |(_, r, _): (Prefix, crate::RouteRef<'_>, bool)| {
            let e = r.attrs.extra().unwrap();
            let own: Vec<u8> = e.own.iter().flat_map(|o| o.1.to_vec()).collect();
            (e.source, own)
        };
        let mut all: Vec<_> = all.map(one).collect();
        all.sort();
        all
    };
    // As the tests have it, the kernel's routes are of `RTPROT_STATIC`.
    let kernels = |protocol| {
        let mut route = connected("10.0.0.0/24", 2);
        route.protocol = protocol;
        KernelUpdate::Changes(vec![KernelChange::Route(route)])
    };
    outputs(|o| rib.kernel(kernels(2), now(), o));
    let of_kernel = (Some(9), vec![0, 0, 0, 2, 0, 0, 0, 0]);
    assert_eq!(there(&rib), [(Some(7), vec![]), of_kernel.clone()]);
    outputs(|o| rib.kernel(on(Vec::new()), now(), o));
    assert_eq!(there(&rib), [of_kernel]);
    outputs(|o| rib.kernel(on(vec![network]), now(), o));
    outputs(|o| rib.kernel(kernels(3), now(), o));
    assert_eq!(there(&rib), [(Some(7), vec![])]);
}

/// Static routes that go somewhere: to a router on one of our networks alone, by the way there
/// is to another, to the link of an interface, and to nowhere in its two other ways.
#[test]
fn static_routes_go_where_they_say() {
    let (mut rib, _, i2) = rib();
    let gateway = |a: &str| Way::Gateway(ip(a));
    let own = networks([
        way("192.0.2.0/27", gateway("10.0.0.7")),
        way("192.0.2.32/27", gateway("10.9.0.7")),
        way("192.0.2.64/27", Way::Recursive(ip("192.0.2.5"))),
        way("192.0.2.96/27", Way::Link("eth1".to_owned())),
        way("192.0.2.128/27", Way::Link("eth9".to_owned())),
        way("192.0.2.160/27", Way::Drop(Hop::UNREACHABLE)),
        way("192.0.2.192/27", Way::Drop(Hop::PROHIBIT)),
    ]);
    outputs(|o| rib.set_origination(own, now(), o));
    let there = installed(&rib);
    let through = |prefix: &str| there.get(&p(prefix)).map(|h| (h.gateway, h.oif));
    assert_eq!(through("192.0.2.0/27"), Some((ip("10.0.0.7"), Some(2))));
    // By the route above, which is as good as one of the kernel's.
    assert_eq!(through("192.0.2.64/27"), Some((ip("10.0.0.7"), Some(2))));
    assert_eq!(through("192.0.2.96/27"), Some((ip("fe80::"), Some(3))));
    assert_eq!(there[&p("192.0.2.160/27")], Hop::UNREACHABLE);
    assert_eq!(there[&p("192.0.2.192/27")], Hop::PROHIBIT);
    // No network of ours has that router, and there is no such interface.
    assert_eq!(there.len(), 5);

    // A next hop of a neighbor's route is found through ours too.
    let route = attrs(&[], "192.0.2.6");
    outputs(|o| rib.update(i2.addr, &announce(&["198.51.100.0/24"], &route), now(), o));
    assert_eq!(
        installed(&rib)[&p("198.51.100.0/24")].gateway,
        ip("10.0.0.7")
    );

    // The other network comes, and the first one goes.
    let far = KernelUpdate::Changes(vec![KernelChange::Route(connected("10.9.0.0/24", 3))]);
    outputs(|o| rib.kernel(far, now(), o));
    let hop = installed(&rib)[&p("192.0.2.32/27")];
    assert_eq!((hop.gateway, hop.oif), (ip("10.9.0.7"), Some(3)));
    let gone = KernelUpdate::Changes(vec![KernelChange::Gone {
        prefix: p("10.0.0.0/24"),
        metric: 0,
    }]);
    outputs(|o| rib.kernel(gone, now(), o));
    let left = installed(&rib);
    for lost in ["192.0.2.0/27", "192.0.2.64/27", "198.51.100.0/24"] {
        assert!(!left.contains_key(&p(lost)), "{lost}");
    }
    let next_hop = rib
        .next_hops()
        .into_iter()
        .find(|n| n.to.addr == ip("192.0.2.6"));
    assert_eq!(next_hop.unwrap().resolution, Resolution::Unresolved);
}

/// `check link` of BIRD: a way that asks for a carrier is there with one alone, and any with the
/// interface up. Of several ways only those are left out that are not there.
#[test]
fn static_routes_follow_the_carrier() {
    let (mut rib, ..) = rib();
    let lit = |way: Way| Way::Lit(Box::new(way));
    let gateway = || Way::Gateway(ip("10.0.0.7"));
    let link = |name: &str| Way::Link(name.to_owned());
    let both = vec![(lit(gateway()), 1), (lit(link("eth1")), 1)];
    let own = networks([
        way("192.0.2.0/27", gateway()),
        way("192.0.2.32/27", lit(gateway())),
        way("192.0.2.64/27", link("eth0")),
        way("192.0.2.96/27", lit(link("eth0"))),
        way("192.0.2.128/27", Way::Several(both)),
        way("192.0.2.160/27", lit(link("eth1"))),
    ]);
    outputs(|o| rib.set_origination(own, now(), o));
    let there = |rib: &Rib| {
        let all = rib.fib_routes_of(V4).map(|(p, hops)| match (p, hops) {
            (Prefix::V4 { addr, .. }, crate::Hops::One(_)) => (addr.octets()[3], 1),
            (Prefix::V4 { addr, .. }, crate::Hops::Several(all)) => (addr.octets()[3], all.len()),
            _ => panic!("{p}"),
        });
        all.collect::<BTreeMap<_, _>>()
            .into_iter()
            .collect::<Vec<_>>()
    };
    let turn = |rib: &mut Rib, faults: &[(u32, Fault)]| {
        let change = KernelChange::Faults(faults.to_vec());
        outputs(|o| rib.kernel(KernelUpdate::Changes(vec![change]), now(), o));
        // Those that changed wait for their time.
        outputs(|o| rib.flush(now() + ORIGINATION_INTERVAL * 2, o));
    };
    let all = [(0, 1), (32, 1), (64, 1), (96, 1), (128, 2), (160, 1)];
    assert_eq!(there(&rib), all);
    turn(&mut rib, &[(2, Fault::NoCarrier)]);
    assert_eq!(there(&rib), [(0, 1), (64, 1), (128, 1), (160, 1)]);
    turn(&mut rib, &[(2, Fault::Down)]);
    assert_eq!(there(&rib), [(0, 1), (128, 1), (160, 1)]);
}

/// Hops as [`static_routes_say_the_interface`] has them.
type Said = Vec<(IpAddr, Option<u32>, bool)>;

/// A router on an interface that the route says: while one of our networks there has it, or in any
/// case with `onlink`, as long as the interface is up.
#[test]
fn static_routes_say_the_interface() {
    let (mut rib, ..) = rib();
    let at = |router: &str, interface: &str, onlink| Way::At {
        router: ip(router),
        interface: interface.to_owned(),
        onlink,
    };
    let near = OnLink {
        prefix: p("10.0.0.0/24"),
        index: 2,
        addr: ip("10.0.0.1"),
    };
    let mut later = now();
    let mut tell = |rib: &mut Rib, change: KernelChange| {
        later += ORIGINATION_INTERVAL * 2;
        outputs(|o| rib.kernel(KernelUpdate::Changes(vec![change]), later, o));
    };
    tell(&mut rib, KernelChange::Networks(vec![near]));
    let several = vec![
        (at("10.0.0.7", "eth0", false), 1),
        (at("172.16.0.1", "eth1", true), 1),
    ];
    let own = networks([
        way("192.0.2.0/27", at("10.0.0.7", "eth0", false)),
        way("192.0.2.32/27", at("10.0.0.8", "eth1", false)),
        way("192.0.2.64/27", at("172.16.0.1", "eth1", true)),
        way("192.0.2.96/27", at("172.16.0.1", "eth1", false)),
        way("192.0.2.128/27", Way::Several(several)),
        way("192.0.2.160/27", at("10.0.0.9", "eth1", true)),
        way("192.0.2.192/27", at("10.0.0.7", "eth9", true)),
    ]);
    outputs(|o| rib.set_origination(own, now(), o));
    let there = |rib: &Rib| {
        let of = |h: &Hop| (h.gateway, h.oif, h.onlink);
        let all = rib.fib_routes_of(V4).map(|(p, hops)| match hops {
            crate::Hops::One(hop) => (p.to_string(), vec![of(&hop)]),
            crate::Hops::Several(all) => (p.to_string(), all.iter().map(|w| of(&w.hop)).collect()),
        });
        all.collect::<BTreeMap<_, _>>()
    };
    let near = || (ip("10.0.0.7"), Some(2), false);
    let far = || (ip("172.16.0.1"), Some(3), true);
    let is = |all: &[(&str, Said)]| {
        let one = |(p, hops): &(&str, _)| (format!("192.0.2.{p}/27"), Vec::clone(hops));
        all.iter().map(one).collect::<BTreeMap<_, _>>()
    };
    let elsewhere = (ip("10.0.0.9"), Some(3), true);
    let all = [
        ("0", vec![near()]),
        ("64", vec![far()]),
        ("128", vec![near(), far()]),
        ("160", vec![elsewhere]),
    ];
    assert_eq!(there(&rib), is(&all));
    tell(&mut rib, KernelChange::Faults(vec![(3, Fault::Down)]));
    assert_eq!(
        there(&rib),
        is(&[("0", vec![near()]), ("128", vec![near()])])
    );
    tell(&mut rib, KernelChange::Faults(vec![(3, Fault::NoCarrier)]));
    assert_eq!(there(&rib), is(&all));
}

/// `bfd` of a static route: it is there while its router answers, and a way of several likewise.
/// What the kernel says anew changes nothing of who does.
#[test]
fn static_routes_wait_for_their_routers() {
    let (mut rib, ..) = rib();
    let gateway = |a: &str| Way::Gateway(ip(a));
    let watched = |a: &str| Way::Alive(Box::new(gateway(a)));
    let both = vec![(watched("10.0.0.7"), 1), (watched("10.0.0.8"), 1)];
    let own = networks([
        way("192.0.2.0/27", watched("10.0.0.7")),
        way("192.0.2.32/27", gateway("10.0.0.7")),
        way("192.0.2.64/27", Way::Several(both)),
        way("192.0.2.96/27", Way::Lit(Box::new(watched("10.0.0.8")))),
    ]);
    outputs(|o| rib.set_origination(own, now(), o));
    let there = |rib: &Rib| {
        let prefixes = rib.fib_routes_of(V4).map(|(p, _)| p.to_string());
        let mut all: Vec<String> = prefixes.collect();
        all.sort();
        all.concat()
    };
    let only = "192.0.2.32/27";
    assert_eq!(there(&rib), only);
    let tell = |rib: &mut Rib, change: KernelChange, at: u32| {
        outputs(|o| rib.kernel(KernelUpdate::Changes(vec![change]), now(), o));
        outputs(|o| rib.flush(now() + ORIGINATION_INTERVAL * 2 * at, o));
    };
    let alive = |all: &[&str]| KernelChange::Alive(all.iter().map(|a| ip(a)).collect());
    tell(&mut rib, alive(&["10.0.0.8"]), 1);
    assert_eq!(there(&rib), "192.0.2.32/27192.0.2.64/27192.0.2.96/27");
    outputs(|o| rib.kernel(table(&[connected("10.0.0.0/24", 2)]), now(), o));
    assert_eq!(there(&rib), "192.0.2.32/27192.0.2.64/27192.0.2.96/27");
    tell(
        &mut rib,
        KernelChange::Faults(vec![(2, Fault::NoCarrier)]),
        2,
    );
    assert_eq!(there(&rib), "192.0.2.32/27192.0.2.64/27");
    tell(&mut rib, alive(&[]), 3);
    assert_eq!(there(&rib), only);
}

/// The networks that policy takes with a carrier alone are not there without one: neither as
/// routes nor for next hops, which go by what else covers them.
#[test]
fn a_network_without_a_carrier_is_none() {
    let (mut rib, _, i2) = rib();
    outputs(|o| rib.set_policies(Box::new(Direct), &[], now(), o));
    let marks = crate::OwnMarks {
        protocol: Some(5),
        ..crate::OwnMarks::default()
    };
    let own = Origination {
        marks,
        ..Origination::default()
    };
    outputs(|o| rib.set_origination(own.clone(), now(), o));
    let network = OnLink {
        prefix: p("10.0.0.0/24"),
        index: 2,
        addr: ip("10.0.0.1"),
    };
    let on = KernelChange::Networks(vec![network]);
    outputs(|o| rib.kernel(KernelUpdate::Changes(vec![on]), now(), o));
    let route = attrs(&[], "10.0.0.6");
    outputs(|o| rib.update(i2.addr, &announce(&["198.51.100.0/24"], &route), now(), o));
    let gateway = |rib: &Rib, net: &str| installed(rib).get(&p(net)).map(|h| h.gateway);
    let far = |rib: &Rib| gateway(rib, "198.51.100.0/24");
    assert_eq!(far(&rib), Some(ip("10.0.0.6")));
    assert!(gateway(&rib, "10.0.0.0/24").is_some());
    let turn = |rib: &mut Rib, change: KernelChange| {
        outputs(|o| rib.kernel(KernelUpdate::Changes(vec![change]), now(), o));
    };
    let dark = || KernelChange::Faults(vec![(2, Fault::NoCarrier)]);
    turn(&mut rib, dark());
    assert_eq!((far(&rib), gateway(&rib, "10.0.0.0/24")), (None, None));
    let wider = connected("10.0.0.0/8", 3);
    turn(&mut rib, KernelChange::Route(wider));
    assert_eq!(far(&rib), Some(ip("10.0.0.6")));
    let oif = |rib: &Rib| installed(rib)[&p("198.51.100.0/24")].oif;
    assert_eq!(oif(&rib), Some(3));
    turn(&mut rib, KernelChange::Faults(Vec::new()));
    assert_eq!(oif(&rib), Some(2));
    assert!(gateway(&rib, "10.0.0.0/24").is_some());
    // The router of a static route is a neighbor all the same.
    turn(&mut rib, dark());
    let to = |way: Way| Origination {
        networks: [("192.0.2.0/24", way)]
            .into_iter()
            .map(|(p, way)| self::way(p, way))
            .collect(),
        ..own.clone()
    };
    let gateway = || Way::Gateway(ip("10.0.0.6"));
    outputs(|o| rib.set_origination(to(gateway()), now(), o));
    assert_eq!(oif(&rib), Some(2));
    outputs(|o| rib.set_origination(to(Way::Lit(Box::new(gateway()))), now(), o));
    assert_eq!(oif(&rib), Some(3));
    // Without a protocol that says so it is there all the same.
    turn(&mut rib, dark());
    assert_eq!(oif(&rib), Some(3));
    outputs(|o| rib.set_policies(Box::new(TellsStatics), &[], now(), o));
    outputs(|o| rib.set_origination(Origination::default(), now(), o));
    assert_eq!(oif(&rib), Some(2));
}

/// Takes the networks of the interfaces but `eth1`, as `direct` of BIRD does with `check link`.
pub(super) struct Direct;

impl crate::Policies for Direct {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> crate::Imported {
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

    fn direct(&self, _: Prefix, _: IpAddr, name: &str, is_lit: bool) -> Option<u16> {
        (is_lit && name != "eth1").then_some(7)
    }

    fn as_in_bird(&self) -> bool {
        true
    }
}

/// The address of a loopback interface is in no route of the kernel's main table, and is
/// announced all the same.
#[test]
fn the_networks_of_interfaces_are_announced() {
    let (mut rib, e1, _) = rib();
    outputs(|o| rib.set_policies(Box::new(Direct), &[], now(), o));
    let marks = crate::OwnMarks {
        protocol: Some(5),
        ..crate::OwnMarks::default()
    };
    let own = Origination {
        marks,
        ..Origination::default()
    };
    outputs(|o| rib.set_origination(own, now(), o));
    let on = |prefix: &str, index| OnLink {
        prefix: p(prefix),
        index,
        addr: p(prefix).addr(),
    };
    let networks = |all: Vec<OnLink>| KernelUpdate::Changes(vec![KernelChange::Networks(all)]);
    outputs(|o| rib.kernel(networks(Vec::new()), now(), o));
    let link = on("127.0.0.0/8", 2);
    let there = vec![on("192.0.2.1/32", 2), on("198.51.100.0/24", 3), link];
    let out = outputs(|o| rib.kernel(networks(there), now(), o));
    assert_eq!(told(&out, &e1), (vec![p("192.0.2.1/32")], vec![]));
    // The kernel may have it as well, to the link.
    assert_eq!(installed(&rib)[&p("192.0.2.1/32")].oif, Some(2));
    let (_, route, _) = rib.own_routes().next().unwrap();
    assert_eq!(route.attrs.extra().unwrap().source, Some(7));
    // Of an interface that is called otherwise now.
    let named = KernelChange::Link {
        index: 3,
        name: "lan".to_owned(),
    };
    let out = outputs(|o| rib.kernel(KernelUpdate::Changes(vec![named]), now(), o));
    assert_eq!(told(&out, &e1), (vec![p("198.51.100.0/24")], vec![]));
    let out = outputs(|o| rib.kernel(networks(vec![]), now(), o));
    let both = vec![p("192.0.2.1/32"), p("198.51.100.0/24")];
    assert_eq!(told(&out, &e1), (vec![], both));
}

/// A next hop on a network of ours that is a route by itself costs nothing, whatever an IGP over
/// the same link says; where it is none, that says what it costs.
#[test]
fn a_network_of_ours_is_nearer_than_an_igp_says() {
    let (mut rib, _, i2) = rib();
    outputs(|o| rib.set_policies(Box::new(Direct), &[], now(), o));
    outputs(|o| rib.set_igp_cost(IgpCost::Learned, now(), o));
    let marks = crate::OwnMarks {
        protocol: Some(5),
        ..crate::OwnMarks::default()
    };
    let own = Origination {
        marks,
        ..Origination::default()
    };
    outputs(|o| rib.set_origination(own, now(), o));
    let on = |prefix: &str, index| OnLink {
        prefix: p(prefix),
        index,
        addr: p(prefix).addr(),
    };
    let there = vec![on("192.0.2.0/24", 2), on("198.51.100.0/24", 3)];
    let networks = KernelUpdate::Changes(vec![KernelChange::Networks(there)]);
    outputs(|o| rib.kernel(networks, now(), o));
    for (prefix, oif, hop) in [
        ("192.0.2.0/24", 2, "192.0.2.9"),
        ("198.51.100.0/24", 3, "198.51.100.9"),
    ] {
        let found = vec![(p(prefix), Some(learned(&[(None, oif)], 10)))];
        outputs(|o| rib.learn(4, found, now(), o));
        let to = format!("203.0.113.{oif}/32");
        let route = announce(&[&to], &attrs(&[], hop));
        outputs(|o| rib.update(i2.addr, &route, now(), o));
    }
    let costs = |rib: &Rib| -> Vec<u32> {
        (rib.next_hops().iter())
            .filter(|n| n.routes > 0 && n.to.addr.to_string().ends_with(".9"))
            .map(|n| n.resolution.cost())
            .collect()
    };
    assert_eq!(costs(&rib), [0, 10]);
    // Policy may prefer what the IGP says (240 is that of a network of ours).
    outputs(|o| rib.set_policies(Box::new(PrefersIgp), &[], now(), o));
    outputs(|o| {
        rib.learn(
            4,
            vec![(p("192.0.2.0/24"), Some(learned(&[(None, 2)], 11)))],
            now(),
            o,
        );
    });
    assert_eq!(costs(&rib), [11, 10]);
}

/// As [`Direct`], with a higher preference for what an IGP has found.
struct PrefersIgp;

impl crate::Policies for PrefersIgp {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        attrs: &AttrSet,
        _: RovState,
    ) -> crate::Imported {
        let mut a = attrs.unpack();
        a.extra.get_or_insert_default().preference = Some(260);
        Verdict::Modified(a.into()).into()
    }

    fn export(
        &self,
        to: &PeerInfo,
        family: AddressFamily,
        prefix: Prefix,
        attrs: &AttrSet,
        rov: RovState,
    ) -> Verdict {
        Direct.export(to, family, prefix, attrs, rov)
    }

    fn direct(&self, prefix: Prefix, addr: IpAddr, name: &str, is_lit: bool) -> Option<u16> {
        Direct.direct(prefix, addr, name, is_lit)
    }

    fn as_in_bird(&self) -> bool {
        true
    }
}

/// Several sources of ours may have a route to one destination: route selection has all.
#[test]
fn a_network_may_be_there_more_than_once() {
    let (mut rib, _, i2) = rib();
    let of = |source: u16, community: u32| Network {
        source: Some(source),
        communities: vec![Community(community)],
        ..Network::default()
    };
    let net = p("192.0.2.0/24");
    let config = |all: &[Network]| {
        let mut own = networks([(net, all[0].clone())]);
        let further = (1u32..).zip(&all[1..]);
        own.further = further.map(|(i, n)| ((net, i), n.clone())).collect();
        own
    };
    let sources = |rib: &Rib| -> Vec<Option<u16>> {
        let all = rib
            .own_routes()
            .map(|(_, r, _)| r.attrs.extra().unwrap().source);
        all.collect()
    };
    let three = [of(1, 1), of(2, 2), of(3, 3)];
    let out = outputs(|o| rib.set_origination(config(&three), now(), o));
    // One of them is the best, whichever came first, and it alone is sent.
    assert_eq!(told(&out, &i2), (vec![net], vec![]));
    assert_eq!(sources(&rib), [Some(1), Some(2), Some(3)]);
    assert_eq!(rib.own_routes().filter(|(_, _, best)| *best).count(), 1);
    // The best goes, and another one is.
    let later = now() + 2 * ORIGINATION_INTERVAL;
    let out = outputs(|o| rib.set_origination(config(&three[1..]), later, o));
    assert_eq!(told(&out, &i2), (vec![net], vec![]));
    assert_eq!(sources(&rib), [Some(2), Some(3)]);
    let later = later + 2 * ORIGINATION_INTERVAL;
    let out = outputs(|o| rib.set_origination(networks([]), later, o));
    assert_eq!(told(&out, &i2), (vec![], vec![net]));
    assert_eq!(rib.own_routes().count(), 0);
}

/// A policy that has one IGP tell of the routes of our own that are static.
struct TellsStatics;

impl Policies for TellsStatics {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> crate::Imported {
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

    fn igps(&self) -> usize {
        1
    }

    fn for_igp(
        &self,
        _: usize,
        from: IpAddr,
        (_, prefix): (AddressFamily, Prefix),
        _: &AttrSet,
        _: RovState,
    ) -> Option<Told> {
        (LocalSource::of(from) == Some(LocalSource::Originated)).then(|| Told {
            type_2: true,
            is_its_own: false,
            metric: prefix.prefix_len().into(),
            tag: 0,
            via: None,
            of: None,
        })
    }
}

fn learned(ways: &[(Option<&str>, u32)], cost: u32) -> Learned {
    Learned {
        ways: ways.iter().map(|(a, oif)| (a.map(ip), *oif, 1)).collect(),
        cost,
        rank: cost,
        own: vec![(7, [1].into())],
    }
}

/// What an IGP has found is a route of ours, with one or several hops, and neighbors' next hops
/// are found through it, the nearer one before the other.
#[test]
fn routes_of_an_igp_are_used_and_lead_to_next_hops() {
    let (mut rib, _, i2) = rib();
    outputs(|o| rib.set_igp_cost(IgpCost::Learned, now(), o));
    let one = |prefix: &str, l: Option<Learned>| vec![(p(prefix), l)];
    let first = learned(&[(Some("10.0.0.7"), 2)], 20);
    let out = outputs(|o| rib.learn(4, one("192.0.2.0/24", Some(first)), now(), o));
    let hop = fib(&out)[0].next_hop.clone().unwrap();
    assert_matches!(&hop, crate::Hops::One(h) if h.gateway == ip("10.0.0.7"));

    // Another way as good: the kernel shares among them.
    let both = learned(&[(Some("10.0.0.7"), 2), (Some("10.0.0.8"), 2)], 20);
    let out = outputs(|o| rib.learn(4, one("192.0.2.0/24", Some(both)), now(), o));
    let change = fib(&out)[0].clone();
    assert_eq!(change.previous, Some(hop));
    let Some(crate::Hops::Several(hops)) = change.next_hop else {
        panic!("{change:?}");
    };
    let gateways: Vec<IpAddr> = hops.iter().map(|w| w.hop.gateway).collect();
    assert_eq!(gateways, [ip("10.0.0.7"), ip("10.0.0.8")]);

    // One on a link of ours, as the kernel has it.
    let link = learned(&[(None, 3)], 10);
    let out = outputs(|o| rib.learn(4, one("192.0.3.0/24", Some(link)), now(), o));
    assert_matches!(&fib(&out)[0].next_hop, Some(crate::Hops::One(h)) if h.is_link());

    // A next hop is found through it, at its cost, which decides: the nearer one is used.
    let far = learned(&[(Some("10.0.0.9"), 2)], 30);
    outputs(|o| rib.learn(4, one("198.18.0.0/24", Some(far)), now(), o));
    let i3 = peer("10.0.0.3", LOCAL_AS.0, 1);
    outputs(|o| rib.peer_up(i3.clone(), now(), o));
    let route = attrs(&[], "198.18.0.1");
    outputs(|o| rib.update(i3.addr, &announce(&["198.51.100.0/24"], &route), now(), o));
    let route = attrs(&[], "192.0.2.1");
    outputs(|o| rib.update(i2.addr, &announce(&["198.51.100.0/24"], &route), now(), o));
    let best = |rib: &Rib| {
        rib.candidates(V4, p("198.51.100.0/24"))
            .first()
            .map(|r| r.peer)
    };
    assert_eq!(best(&rib), Some(i2.addr));
    // The kernel's routes are read whole again, which these are not among.
    let update = KernelUpdate::Table {
        faults: Vec::new(),
        networks: Vec::new(),
        link_locals: Vec::new(),
        addresses: Vec::new(),
        routes: vec![connected("10.0.0.0/24", 2)],
        links: vec![(2, "eth0".to_owned()), (3, "eth1".to_owned())],
    };
    outputs(|o| rib.kernel(update, now(), o));
    assert_eq!(best(&rib), Some(i2.addr));
    // It gets farther than the other.
    let farther = learned(&[(Some("10.0.0.7"), 2)], 40);
    outputs(|o| rib.learn(4, one("192.0.2.0/24", Some(farther)), now(), o));
    assert_eq!(best(&rib), Some(i3.addr));
    // And goes, and with it what is found through it.
    outputs(|o| rib.learn(4, one("198.18.0.0/24", None), now(), o));
    assert_eq!(best(&rib), Some(i2.addr));

    // The protocol goes by another number: nothing changes. None is left: its routes go.
    let out = fib(&outputs(|o| rib.learn_from(&[(4, 5)], now(), o)));
    assert!(out.iter().all(|c| c.next_hop == c.previous), "{out:?}");
    let out = outputs(|o| rib.learn_from(&[], now(), o));
    assert_eq!(fib(&out).iter().filter(|c| c.next_hop.is_none()).count(), 3);
    assert_eq!(best(&rib), None);
}

/// RFC 8966 §3.5.4: a protocol may say that packets for a prefix are to go nowhere, and not where
/// a shorter one leads; next hops in it cannot be reached either.
#[test]
fn a_route_that_was_found_may_lead_nowhere() {
    let (mut rib, _, i2) = rib();
    let route = vec![
        (p("192.0.2.0/24"), Some(learned(&[], 0))),
        (
            p("192.0.0.0/16"),
            Some(learned(&[(Some("10.0.0.7"), 2)], 10)),
        ),
    ];
    outputs(|o| rib.learn(4, route, now(), o));
    assert_eq!(installed(&rib)[&p("192.0.2.0/24")], Hop::UNREACHABLE);
    for (net, hop) in [
        ("198.51.100.0/24", "192.0.2.9"),
        ("198.51.101.0/24", "192.0.3.9"),
    ] {
        let route = announce(&[net], &attrs(&[], hop));
        outputs(|o| rib.update(i2.addr, &route, now(), o));
    }
    let there = installed(&rib);
    assert!(!there.contains_key(&p("198.51.100.0/24")));
    assert_eq!(there[&p("198.51.101.0/24")].gateway, ip("10.0.0.7"));
}

/// A router that is in none of our networks is on the link that the protocol says, for as long
/// as a route leads to it.
#[test]
fn a_router_of_no_network_is_on_its_link() {
    let (mut rib, ..) = rib();
    let to = |net: &str, a: &str, oif| vec![(p(net), Some(learned(&[(Some(a), oif)], 10)))];
    outputs(|o| rib.learn(4, to("192.0.2.0/24", "10.55.0.1", 3), now(), o));
    outputs(|o| rib.learn(4, to("192.0.3.0/24", "10.55.0.1", 3), now(), o));
    // On the network of the first interface, and on that of another than it says.
    outputs(|o| rib.learn(4, to("192.0.4.0/24", "10.0.0.7", 2), now(), o));
    outputs(|o| rib.learn(4, to("192.0.5.0/24", "10.0.0.8", 3), now(), o));
    let way = |rib: &Rib, net: &str| {
        let hop = installed(rib).get(&p(net)).copied();
        hop.map(|h| (h.gateway.to_string(), h.oif.unwrap(), h.onlink))
    };
    let far = Some(("10.55.0.1".to_owned(), 3, true));
    assert_eq!(way(&rib, "192.0.2.0/24"), far);
    assert_eq!(
        way(&rib, "192.0.4.0/24"),
        Some(("10.0.0.7".to_owned(), 2, false))
    );
    assert_eq!(
        way(&rib, "192.0.5.0/24"),
        Some(("10.0.0.8".to_owned(), 3, true))
    );
    outputs(|o| rib.learn(4, vec![(p("192.0.2.0/24"), None)], now(), o));
    assert_eq!(way(&rib, "192.0.3.0/24"), far);
    // It moves.
    outputs(|o| rib.learn(4, to("192.0.3.0/24", "10.55.0.1", 2), now(), o));
    assert_eq!(
        way(&rib, "192.0.3.0/24"),
        Some(("10.55.0.1".to_owned(), 2, true))
    );
    // Nothing leads there any longer, and nobody else finds it.
    outputs(|o| rib.learn(4, vec![(p("192.0.3.0/24"), None)], now(), o));
    outputs(|o| rib.learn(4, vec![(p("192.0.5.0/24"), None)], now(), o));
    let own = networks([way_of("192.0.6.0/24", "10.55.0.1")]);
    outputs(|o| rib.set_origination(own, now(), o));
    assert_eq!(way(&rib, "192.0.6.0/24"), None);
}

fn way_of(net: &str, router: &str) -> (Prefix, Network) {
    way(net, Way::Recursive(ip(router)))
}

/// Several protocols have found one network: each has a route of its own, and of those that policy
/// prefers alike the one with the lowest rank is used, and then that of the first protocol.
#[test]
fn routes_of_several_igps_are_chosen_among() {
    let (mut rib, ..) = rib();
    let net = p("192.0.2.0/24");
    let learn = |rib: &mut Rib, source, gateway, rank| {
        let route = Learned {
            rank,
            ..learned(&[(Some(gateway), 2)], 20)
        };
        outputs(|o| rib.learn(source, vec![(net, Some(route))], now(), o));
    };
    // The best, and how many there are.
    let sources = |rib: &Rib| -> (Option<u16>, usize) {
        let all = rib.candidates(V4, net);
        let of = |r: &crate::RouteRef<'_>| r.attrs.extra().and_then(|e| e.source);
        (all.first().and_then(of), all.len())
    };
    learn(&mut rib, 7, "10.0.0.7", 3);
    learn(&mut rib, 9, "10.0.0.9", 2);
    learn(&mut rib, 8, "10.0.0.8", 2);
    assert_eq!(sources(&rib), (Some(8), 3));
    learn(&mut rib, 8, "10.0.0.8", 5);
    assert_eq!(sources(&rib), (Some(9), 3));
    // The numbers change, and one of them is no more.
    outputs(|o| rib.learn_from(&[(9, 1), (7, 9)], now(), o));
    assert_eq!(sources(&rib), (Some(1), 2));
    outputs(|o| rib.learn(1, vec![(net, None)], now(), o));
    assert_eq!(sources(&rib), (Some(9), 1));
    outputs(|o| rib.learn(9, vec![(net, None)], now(), o));
    assert_eq!(sources(&rib), (None, 0));
}

/// Another router may tell of a network that we are in as well: what is on it is reached there
/// all the same, and not through that router.
#[test]
fn a_network_of_ours_is_not_gone_to_through_an_igp() {
    let (mut rib, ..) = rib();
    let own = networks([way("192.0.2.0/24", Way::Gateway(ip("10.0.0.7")))]);
    outputs(|o| rib.set_origination(own, now(), o));
    let gateway = |rib: &Rib| installed(rib)[&p("192.0.2.0/24")].gateway;
    assert_eq!(gateway(&rib), ip("10.0.0.7"));
    let learn = |rib: &mut Rib, net: &str| {
        let found = learned(&[(Some("10.0.0.9"), 2)], 2);
        outputs(|o| rib.learn(4, vec![(p(net), Some(found))], now(), o));
    };
    learn(&mut rib, "10.0.0.0/24");
    assert_eq!(gateway(&rib), ip("10.0.0.7"));
    // Nor does it matter that it tells of the router alone, which is a neighbor of ours for this
    // route. One that is `recursive` goes by what it tells, until that router is one as well.
    learn(&mut rib, "10.0.0.7/32");
    learn(&mut rib, "10.0.0.8/32");
    assert_eq!(gateway(&rib), ip("10.0.0.7"));
    let far = |rib: &Rib| installed(rib)[&p("198.18.0.0/24")].gateway;
    let first = way("192.0.2.0/24", Way::Gateway(ip("10.0.0.7")));
    let recursive = way("198.18.0.0/24", Way::Recursive(ip("10.0.0.8")));
    let mut own = vec![first, recursive];
    outputs(|o| rib.set_origination(networks(own.clone()), now(), o));
    assert_eq!((gateway(&rib), far(&rib)), (ip("10.0.0.7"), ip("10.0.0.9")));
    own.push(way("192.0.3.0/24", Way::Gateway(ip("10.0.0.8"))));
    outputs(|o| rib.set_origination(networks(own), now(), o));
    assert_eq!((gateway(&rib), far(&rib)), (ip("10.0.0.7"), ip("10.0.0.8")));
    // One to more than the network says as little.
    learn(&mut rib, "10.0.0.0/8");
    assert_eq!(gateway(&rib), ip("10.0.0.7"));
}

/// A static route with several ways goes those that there are.
#[test]
fn a_static_route_goes_several_ways() {
    let (mut rib, ..) = rib();
    let gateway = |a: &str, weight| (Way::Gateway(ip(a)), weight);
    let ways = vec![
        gateway("10.0.0.7", 1),
        gateway("10.9.0.7", 3),
        gateway("10.0.0.8", 2),
    ];
    let own = networks([way("192.0.2.0/24", Way::Several(ways))]);
    let shares = |out: &[Output]| {
        let last = fib(out).last().unwrap().next_hop.clone();
        let Some(crate::Hops::Several(hops)) = last else {
            panic!("{last:?}");
        };
        let share = |w: &crate::multipath::Weighted| (w.hop.gateway, w.weight);
        hops.iter().map(share).collect::<Vec<_>>()
    };
    let out = outputs(|o| rib.set_origination(own, now(), o));
    // The greatest share first.
    let near = [(ip("10.0.0.8"), 2), (ip("10.0.0.7"), 1)];
    assert_eq!(shares(&out), near);
    // The third one's network comes.
    let far = KernelUpdate::Changes(vec![KernelChange::Route(connected("10.9.0.0/24", 3))]);
    let mut out = outputs(|o| rib.kernel(far, now(), o));
    out.extend(outputs(|o| rib.flush(now() + ORIGINATION_INTERVAL, o)));
    let all = [(ip("10.9.0.7"), 3), near[0], near[1]];
    assert_eq!(shares(&out), all);
}

/// Keeps the routers that export policy hears that our routes go to.
struct Heard(std::sync::Arc<std::sync::Mutex<Vec<Option<IpAddr>>>>);

impl Policies for Heard {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> crate::Imported {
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

    fn export_validated(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        egress: &crate::Egress<'_>,
    ) -> Verdict {
        self.0.lock().unwrap().push(egress.gateway);
        Verdict::Accept
    }
}

/// Neighbors may be told of the router that a route of ours goes to, if it is one.
#[test]
fn a_route_that_goes_several_ways_has_no_one_router() {
    let gateway = |a: &str| Way::Gateway(ip(a));
    let two = vec![(gateway("10.0.0.7"), 1), (gateway("10.0.0.8"), 1)];
    for (to, router) in [
        (gateway("10.0.0.7"), Some(ip("10.0.0.7"))),
        (Way::Several(two), None),
    ] {
        let (mut rib, ..) = rib();
        let heard = std::sync::Arc::default();
        let policies = Heard(std::sync::Arc::clone(&heard));
        outputs(|o| rib.set_policies(Box::new(policies), &[], now(), o));
        let own = networks([way("192.0.2.0/24", to)]);
        outputs(|o| rib.set_origination(own, now(), o));
        let all = heard.lock().unwrap().clone();
        assert!(
            !all.is_empty() && all.iter().all(|h| *h == router),
            "{all:?}"
        );
    }
}

/// An IGP hears of what policy says, of where it goes, and of each change once.
#[test]
fn an_igp_tells_others_of_what_policy_says() {
    let (mut rib, ..) = rib();
    outputs(|o| rib.set_policies(Box::new(TellsStatics), &[], now(), o));
    let told = |out: &[Output]| {
        let one = |o: &Output| match o {
            Output::Igp {
                igp: 0,
                prefix,
                told,
            } => Some((*prefix, told.map(|t| (t.metric, t.via)))),
            _ => None,
        };
        out.iter().filter_map(one).collect::<Vec<_>>()
    };
    let to = |a: &str| way("192.0.2.0/24", Way::Gateway(ip(a)));
    let own = networks([to("10.0.0.7"), network("192.0.3.0/25")]);
    let out = outputs(|o| rib.set_origination(own.clone(), now(), o));
    let via = |a: &str| Some((ip(a), 2));
    let first = (p("192.0.2.0/24"), Some((24, via("10.0.0.7"))));
    let second = (p("192.0.3.0/25"), Some((25, None)));
    assert_eq!(told(&out), [first, second]);
    // What it has found itself is none of those.
    let l = learned(&[(Some("10.0.0.7"), 2)], 20);
    let out = outputs(|o| rib.learn(4, vec![(p("198.18.0.0/24"), Some(l))], now(), o));
    assert_eq!(told(&out), []);
    // Asked again, it knows; one that has started anew is told all.
    assert_eq!(told(&outputs(|o| rib.tell_igps(false, o))), []);
    assert_eq!(told(&outputs(|o| rib.tell_igps(true, o))), [first, second]);
    // One in another place is not told again; one that is new there is told all.
    rib.move_igps(&[Some(0)]);
    assert_eq!(told(&outputs(|o| rib.tell_igps(false, o))), []);
    rib.move_igps(&[None]);
    assert_eq!(told(&outputs(|o| rib.tell_igps(false, o))), [first, second]);
    // The route goes elsewhere, and goes.
    let later = now() + ORIGINATION_INTERVAL;
    let own = networks([to("10.0.0.8"), network("192.0.3.0/25")]);
    let mut out = outputs(|o| rib.set_origination(own, now(), o));
    out.extend(outputs(|o| rib.flush(later, o)));
    let moved = (p("192.0.2.0/24"), Some((24, via("10.0.0.8"))));
    assert_eq!(told(&out).last(), Some(&moved));
    let out = outputs(|o| rib.set_origination(Origination::default(), later, o));
    let mut gone = told(&out);
    gone.sort();
    assert_eq!(gone, [(p("192.0.2.0/24"), None), (p("192.0.3.0/25"), None)]);
}
