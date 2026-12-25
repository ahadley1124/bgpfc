//! Routes of our own (RFC 4271 §9.4, §9.2.1.2; RFC 8481 §4).

use std::collections::BTreeMap;

use bgpfc_rpki::Enforcement;
use proptest::prelude::*;

use super::nexthop::{all, connected, table, vrps};
use super::*;
use crate::local::ORIGINATION_INTERVAL;
use crate::nexthop::{Hop, KernelChange, KernelRoute, KernelUpdate, Via};
use crate::{LocalSource, Network, Origination, Verdict};

/// `rtm_protocol` of OSPF routes, and of static ones.
const OSPF: u8 = 188;
const STATIC: u8 = 4;

fn network(prefix: &str) -> (Prefix, Network) {
    (p(prefix), Network::default())
}

fn networks(all: impl IntoIterator<Item = (Prefix, Network)>) -> Origination {
    Origination {
        aggregates: BTreeMap::new(),
        networks: all.into_iter().collect(),
        protocols: Vec::new(),
    }
}

fn route(prefix: &str, metric: u32, protocol: u8) -> KernelRoute {
    KernelRoute {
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
        Verdict::Modified(a).into()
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
        aggregates: BTreeMap::new(),
        networks: BTreeMap::new(),
        protocols: vec![OSPF],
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
