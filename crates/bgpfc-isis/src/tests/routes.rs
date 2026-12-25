//! Networks of one level: every router finds the ways that the links say there are.

use std::time::Duration;

use bgpfc_crypto::Hash;
use proptest::prelude::*;

use super::net::{Link, Net, SECOND, link, networks};
use super::system;
use crate::auth::{Auth, Key};
use crate::{Config, Event, External, Kind, Level, Levels, State};

const AREA: &str = "49.0001";

fn build(net: &mut Net, levels: Levels, routers: usize, links: &[Link]) {
    for r in 1..=routers {
        net.add_router(r, AREA, levels);
    }
    for (l, link) in links.iter().enumerate() {
        net.connect(l + 1, link.clone());
    }
}

/// Three routers with a link of two between each pair.
fn triangle() -> [Link; 3] {
    [
        link(Kind::PointToPoint, &[(1, 1), (2, 1)]),
        link(Kind::PointToPoint, &[(2, 5), (3, 5)]),
        link(Kind::PointToPoint, &[(1, 5), (3, 5)]),
    ]
}

#[test]
fn two_routers_on_a_link_of_two() {
    for levels in [Levels::ONE, Levels::TWO] {
        for multi_topology in [false, true] {
            let mut net = Net::new();
            net.multi_topology = multi_topology;
            build(&mut net, levels, 2, &triangle()[..1]);
            net.run(SECOND / 100);
            assert_eq!(net.state(1, 1, 2), Some(State::Up));
            assert_eq!(net.state(2, 1, 1), Some(State::Up));
            net.run(2 * SECOND);
            net.check().unwrap();
            assert_eq!(net.routers[&1].hostname(system(2)).as_deref(), Some("r2"));
        }
    }
}

#[test]
fn a_lan_has_somebody_who_speaks_for_it() {
    let mut net = Net::new();
    let lan = link(Kind::Broadcast, &[(1, 10), (2, 10), (3, 10), (4, 10)]);
    build(&mut net, Levels::TWO, 4, &[lan]);
    let speaks = |net: &Net| {
        let all = net.routers.values().map(|i| {
            let circuit = i.circuits().next().unwrap();
            assert_eq!(circuit.designated(Level::One), None);
            circuit.designated(Level::Two).map(|n| n.system)
        });
        all.collect::<Vec<_>>()
    };
    net.run(5 * SECOND);
    assert_eq!(speaks(&net), [None; 4]);
    net.run(15 * SECOND);
    net.check().unwrap();
    // The highest address, as the priorities are the same.
    assert_eq!(speaks(&net), [Some(system(4)); 4]);
    assert!(net.same_databases(Level::Two));
    // It goes silent, and another takes over within its shorter holding time.
    net.routers.remove(&4);
    net.links.get_mut(&1).unwrap().ends.retain(|(r, _)| *r != 4);
    net.run(20 * SECOND);
    net.check().unwrap();
    assert_eq!(speaks(&net), [Some(system(3)); 3]);
    // One with a higher priority takes over at once (§8.4.4), and the LAN of the one
    // before is forgotten.
    let lan = |net: &Net| {
        let lsps = net.routers[&1].database(net.now);
        let lans = lsps.filter(|(_, h, _)| h.entry.id.node.is_lan() && h.entry.lifetime != 0);
        lans.map(|(_, h, _)| h.entry.id.node.system)
            .collect::<Vec<_>>()
    };
    assert_eq!(lan(&net), [system(3), system(4)]);
    let mut config = net.circuit(1, 1, Kind::Broadcast, 10);
    config.priority = 100;
    net.with(1, |i, now, out| i.circuit_up(config, now, out));
    net.run(5 * SECOND);
    net.check().unwrap();
    assert_eq!(speaks(&net), [Some(system(1)); 3]);
    assert_eq!(lan(&net), [system(1), system(4)]);
}

#[test]
fn a_link_that_dies_without_a_word_is_noticed() {
    let mut net = Net::new();
    build(&mut net, Levels::TWO, 3, &triangle());
    net.run(10 * SECOND);
    net.check().unwrap();
    net.cut(1, true);
    net.run(35 * SECOND);
    assert_eq!(net.state(1, 1, 2), None);
    // Its network is still there on both sides.
    let routes = &net.told[&3];
    assert!(networks(1).iter().all(|p| routes[p].hops.len() == 2));
    net.links.get_mut(&1).unwrap().up = true;
    net.run(15 * SECOND);
    net.check().unwrap();
}

#[test]
fn a_router_that_starts_again_catches_up() {
    // §7.3.16.1: what it said before it went is out there with higher numbers.
    let mut net = Net::new();
    build(&mut net, Levels::TWO, 3, &triangle());
    for round in 0..3 {
        net.run(30 * SECOND);
        net.check().unwrap_or_else(|e| panic!("round {round}: {e}"));
        assert!(net.same_databases(Level::Two));
        net.routers.remove(&2);
        net.add_router(2, AREA, Levels::TWO);
        for (l, link) in net.links.clone() {
            for (_, metric) in link.ends.iter().filter(|(r, _)| *r == 2) {
                let config = net.circuit(2, l, link.kind, *metric);
                net.with(2, |i, now, out| i.circuit_up(config, now, out));
            }
        }
    }
}

#[test]
fn one_that_stops_says_so() {
    let mut net = Net::new();
    let mut links = triangle().to_vec();
    links[2].kind = Kind::Broadcast;
    build(&mut net, Levels::BOTH, 3, &links);
    net.run(30 * SECOND);
    net.with(1, |i, now, out| {
        i.stop(now, out);
        // Whatever routes there are go with the process.
        out.retain(|o| !matches!(o, crate::Output::Route(..)));
    });
    net.routers.remove(&1);
    net.run(SECOND);
    assert_eq!(
        (net.state(2, 1, 1), net.state(3, 3, 1)),
        (Some(State::Initializing), Some(State::Initializing))
    );
    for router in [2, 3] {
        let mut left = net.routers[&router].database(net.now);
        let of_1 = |h: &crate::pdu::Lsp| h.entry.id.node.system == system(1);
        assert!(left.all(|(_, h, _)| !of_1(&h) || h.entry.lifetime == 0));
    }
}

#[test]
fn lsps_are_renewed_and_those_of_the_dead_go() {
    let mut net = Net::new();
    build(&mut net, Levels::TWO, 3, &triangle());
    net.run(30 * SECOND);
    let sent = net.sent;
    net.run(3600 * SECOND);
    net.check().unwrap();
    assert!(net.same_databases(Level::Two));
    // Four new ones an hour of each, each to two neighbors at most and acknowledged, and
    // hellos every three seconds, a quarter less at most.
    let hellos = 6 * 3600 * 4 / (3 * 3);
    assert!(net.sent - sent < hellos + 200, "{}", net.sent - sent);
    net.cut(1, false);
    net.cut(3, false);
    net.run(1300 * SECOND);
    let known = |r: usize| net.routers[&r].database(net.now).count();
    assert_eq!((known(1), known(2)), (1, 2));
}

#[test]
fn keys_keep_others_out() {
    let key = |id, hash, secret: &str| Key {
        id,
        hash,
        secret: secret.as_bytes().to_vec(),
    };
    let auths = [
        Auth::Password(b"secret".to_vec()),
        Auth::Keys(vec![key(1, Hash::Md5, "a")]),
        Auth::Keys(vec![key(
            7,
            Hash::Sha256,
            "a long secret, longer than a digest of SHA-256",
        )]),
    ];
    for auth in auths {
        let mut net = Net::new();
        (net.auth, net.lsp_auth) = (auth.clone(), auth.clone());
        let lan = link(Kind::Broadcast, &[(1, 10), (2, 10), (3, 10)]);
        build(&mut net, Levels::BOTH, 3, &[lan]);
        net.run(20 * SECOND);
        net.check().unwrap();
        // A purge has to be signed as well.
        net.cut(1, false);
        net.bring_up(1);
        net.run(30 * SECOND);
        net.check().unwrap();
        // One that has another key for hellos is no neighbor.
        let mut config = net.circuit(3, 1, Kind::Broadcast, 10);
        config.auth = Auth::Keys(vec![key(1, Hash::Md5, "b")]);
        net.with(3, |i, now, out| i.circuit_up(config, now, out));
        net.run(60 * SECOND);
        assert_eq!((net.state(1, 1, 3), net.state(3, 1, 1)), (None, None));
        assert_eq!(net.state(1, 1, 2), Some(State::Up));
    }
}

#[test]
fn an_overloaded_router_is_gone_around() {
    for multi_topology in [false, true] {
        let mut net = Net::new();
        net.multi_topology = multi_topology;
        // 1 to 3 is by 2, and later straight.
        build(&mut net, Levels::TWO, 3, &{
            let mut all = triangle();
            all[2].ends = vec![(1, 50), (3, 50)];
            all
        });
        net.run(10 * SECOND);
        let far = networks(2)[1];
        assert_eq!(net.cost(1, super::net::loopbacks(3)[1]).unwrap().1, 6);
        let config = net.config(2, AREA, Levels::TWO);
        let overload = |yes| Config {
            overload: yes,
            ..config.clone()
        };
        net.with(2, |i, now, out| i.reconfigure(overload(true), now, out));
        net.run(8 * SECOND);
        for prefix in super::net::loopbacks(3) {
            assert_eq!(net.cost(1, prefix).unwrap().1, 50);
        }
        // What is its own is still reached, at the cost through it.
        assert_eq!(net.cost(1, far).unwrap().1, 6);
        assert!(
            super::net::loopbacks(2)
                .iter()
                .all(|p| net.cost(1, *p).unwrap().1 == 1)
        );
        net.with(2, |i, now, out| i.reconfigure(overload(false), now, out));
        net.run(8 * SECOND);
        net.check().unwrap();
    }
}

#[test]
fn many_prefixes_are_told_in_many_lsps() {
    let mut net = Net::new();
    build(&mut net, Levels::TWO, 3, &triangle());
    net.run(5 * SECOND);
    let prefix = |i: u32| {
        let v4 = std::net::Ipv4Addr::from(0x6440_0000 + i * 256);
        bgpfc_wire::prefix::Prefix::new(v4.into(), 24).unwrap()
    };
    let external = Some(External { metric: 9, tag: 77 });
    net.with(1, |i, now, _| {
        (0..5000).for_each(|n| i.set_external(prefix(n), external, now));
    });
    net.run(20 * SECOND);
    assert_eq!(net.cost(3, prefix(4999)).unwrap().1, 14);
    let lsps = |net: &Net| -> Vec<_> {
        let all = net.routers[&3].database(net.now);
        all.map(|(_, h, _)| (h.entry.id, h.entry.sequence))
            .collect()
    };
    let before = lsps(&net);
    assert!((50..70).contains(&before.len()), "{}", before.len());
    // One that goes is news in one LSP, and one that comes has its place.
    net.with(1, |i, now, _| i.set_external(prefix(10), None, now));
    net.run(10 * SECOND);
    let after = lsps(&net);
    assert_eq!(before.iter().zip(&after).filter(|(a, b)| a != b).count(), 1);
    assert_eq!(net.cost(3, prefix(10)), None);
    net.with(1, |i, now, _| i.set_external(prefix(10), external, now));
    net.run(10 * SECOND);
    assert_eq!(net.cost(3, prefix(10)).unwrap().1, 14);
    let again = lsps(&net);
    assert_eq!(after.iter().zip(&again).filter(|(a, b)| a != b).count(), 1);
    // All of them go.
    net.with(1, |i, now, _| {
        (0..5000).for_each(|n| i.set_external(prefix(n), None, now));
    });
    net.run(20 * SECOND);
    net.check().unwrap();
}

#[test]
fn more_than_all_lsps_hold_is_left_out() {
    let mut net = Net::new();
    net.mtu = 512;
    build(&mut net, Levels::TWO, 2, &triangle()[..1]);
    let prefix = |i: u32| {
        let v6 = std::net::Ipv6Addr::from((0x2001_0db8_u128 << 96) + (u128::from(i) << 32));
        bgpfc_wire::prefix::Prefix::new(v6.into(), 96).unwrap()
    };
    net.with(1, |i, now, _| {
        let external = Some(External { metric: 1, tag: 1 });
        (0..6000).for_each(|n| i.set_external(prefix(n), external, now));
    });
    net.run(60 * SECOND);
    let full = net.events.iter().rev().find_map(|(_, e)| match e {
        Event::Full { left_out, .. } => Some(*left_out),
        _ => None,
    });
    let routes = net.told[&2].len();
    assert!(routes > 3800, "{routes}");
    assert_eq!(routes + full.unwrap(), 6000 + 6);
}

fn networks_of_all_kinds() -> impl Strategy<Value = (usize, Vec<Link>, Vec<(usize, bool)>)> {
    (2..8usize).prop_flat_map(|routers| {
        let metric = 1..5u32;
        let two = (1..=routers, 1..=routers, metric.clone(), metric.clone())
            .prop_filter("a link to itself", |(a, b, ..)| a != b)
            .prop_map(|(a, b, x, y)| link(Kind::PointToPoint, &[(a, x), (b, y)]));
        let many = proptest::sample::subsequence((1..=routers).collect::<Vec<_>>(), 2..=routers)
            .prop_flat_map(move |all| {
                let n = all.len();
                (Just(all), proptest::collection::vec(1..5u32, n))
            })
            .prop_map(|(all, metrics)| {
                let ends: Vec<_> = all.into_iter().zip(metrics).collect();
                link(Kind::Broadcast, &ends)
            });
        let links = proptest::collection::vec(prop_oneof![2 => two, 1 => many], 1..9);
        links.prop_flat_map(move |links| {
            let n = links.len();
            let cuts = proptest::collection::vec((1..=n, any::<bool>()), 0..4);
            (Just(routers), Just(links), cuts)
        })
    })
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Whatever the network, whatever is lost of it, and however its links go and come,
    /// the routes are those that the links allow.
    #[test]
    fn routes_are_the_shortest_ways(
        (routers, links, cuts) in networks_of_all_kinds(),
        level in prop_oneof![Just(Levels::ONE), Just(Levels::TWO)],
        multi_topology: bool,
        loss in proptest::option::of(4..20u64),
    ) {
        let mut net = Net::new();
        net.multi_topology = multi_topology;
        net.loss = loss;
        build(&mut net, level, routers, &links);
        let calm = |net: &mut Net| {
            net.run(40 * SECOND);
            net.loss = None;
            net.run(60 * SECOND);
            net.loss = loss;
        };
        calm(&mut net);
        prop_assert_eq!(net.check(), Ok(()));
        for (l, silent) in cuts {
            if net.links[&l].up {
                net.cut(l, silent);
                net.run(Duration::from_millis(1500));
                if silent {
                    // Nobody tells of a network that nobody is on.
                    net.cut(l, false);
                }
            } else {
                net.bring_up(l);
            }
            calm(&mut net);
            prop_assert_eq!(net.check(), Ok(()));
        }
    }
}
