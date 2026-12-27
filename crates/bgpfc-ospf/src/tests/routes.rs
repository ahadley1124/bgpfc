//! Networks of one area: every router finds the ways that the links say there are.

use std::time::Duration;

use bgpfc_crypto::Hash;
use bgpfc_wire::types::Afi;
use proptest::prelude::*;

use super::net::{ALL, Link, Net, plain};
use super::rid;
use crate::auth::{Auth, How, Key};
use crate::config::BACKBONE;
use crate::interface::InterfaceState::{Backup, Designated, Other};
use crate::neighbor::State;
use crate::{Event, InterfaceConfig, Kind, Ospf, Version};

const SECOND: Duration = Duration::from_secs(1);

fn link(kind: Kind, ends: &[(usize, u16)]) -> Link {
    Link {
        kind,
        area: BACKBONE,
        ends: ends.to_vec(),
        up: true,
    }
}

/// Every pair of `routers` on `links`, all in the backbone.
fn build(net: &mut Net, routers: usize, links: &[Link]) {
    for r in 1..=routers {
        net.add_router(r, &plain());
    }
    for (l, link) in links.iter().enumerate() {
        net.connect(l + 1, link.clone());
    }
}

#[test]
fn two_routers_on_a_link_of_two() {
    for (version, afi) in ALL {
        let mut net = Net::new(version, afi);
        build(
            &mut net,
            2,
            &[link(Kind::PointToPoint, &[(1, 10), (2, 20)])],
        );
        net.run(SECOND);
        assert_eq!(net.state(1, 1, 2), Some(State::Full), "{version:?}");
        net.check().unwrap();
        let mut net = Net::new(version, afi);
        build(
            &mut net,
            2,
            &[link(Kind::PointToPoint, &[(1, 10), (2, 20)])],
        );
        net.run(SECOND / 100);
        assert_eq!(net.state(1, 1, 2), Some(State::Full));
    }
}

/// Next hops are each there once at every router on the way: they would be 2 to the power of 39
/// at the end of this chain if those of both links were counted.
#[test]
fn two_links_between_every_two_of_a_long_chain() {
    let pairs = (1..40).flat_map(|r| [r, r]);
    let links: Vec<Link> = pairs
        .map(|r| link(Kind::PointToPoint, &[(r, 10), (r + 1, 10)]))
        .collect();
    let mut net = Net::new(Version::V2, Afi::Ipv4);
    build(&mut net, 40, &links);
    net.run(60 * SECOND);
    net.check().unwrap();
}

/// The number of an interface may stand for our end of a link in the place of our address, and a
/// link may have no link-LSA, whose next hop is then where the Hellos come from (RFC 5340
/// §4.4.3.8).
#[test]
fn links_of_two_do_without_what_is_not_needed() {
    for (version, afi) in ALL {
        if (version, afi) == (Version::V3, bgpfc_wire::types::Afi::Ipv4) {
            // RFC 5838 §2.5: only the link-LSA has the address of IPv4.
            continue;
        }
        let mut net = Net::new(version, afi);
        net.change = |c| {
            (c.end, c.mask, c.no_link_lsa) = (crate::End::Number, 0, true);
        };
        let links = [
            link(Kind::PointToPoint, &[(1, 10), (2, 20)]),
            link(Kind::PointToPoint, &[(1, 10), (2, 20)]),
            link(Kind::PointToPoint, &[(2, 10), (3, 20)]),
        ];
        build(&mut net, 3, &links);
        net.run(20 * SECOND);
        net.check().unwrap();
        let of_links = |(at, ..): &(crate::At, _, _)| matches!(at, crate::At::Link(_));
        let all = net.routers[&1].database(net.now);
        assert_eq!(all.filter(of_links).count(), 0);
    }
}

/// §10.6: who describes its database to us has heard us, whether its last Hello said so or not.
#[test]
fn a_description_says_that_we_are_heard() {
    for (version, afi) in ALL {
        let mut net = Net::new(version, afi);
        build(
            &mut net,
            2,
            &[link(Kind::PointToPoint, &[(1, 10), (2, 20)])],
        );
        net.run(8 * SECOND);
        for (r, n) in [(1, 2), (2, 1)] {
            net.with(r, |o, now, out| {
                o.set_state(1, rid(n), State::Init, "a test", now, out);
            });
        }
        // Long before the next Hello.
        net.with(2, |o, now, out| {
            o.start_exchange(1, rid(1), "a test", now, out);
        });
        net.run(SECOND / 10);
        assert_eq!(net.state(1, 1, 2), Some(State::Full), "{version:?}");
    }
}

/// An address by itself is an address of the router's, whatever its interface costs.
#[test]
fn an_address_by_itself_costs_nothing_more() {
    for (version, afi) in ALL {
        let mut net = Net::new(version, afi);
        let links = [link(Kind::PointToPoint, &[(1, 10), (2, 20)])];
        build(&mut net, 2, &links);
        let host = super::net::loopback(afi, 9);
        let config = InterfaceConfig {
            addresses: vec![(host.addr(), host.prefix_len())],
            ..net.interface(2, 7, BACKBONE, Kind::Passive, 50)
        };
        net.with(2, |o, now, out| o.interface_up(config, now, out));
        net.run(SECOND * 10);
        assert_eq!(net.told[&1][&host].cost, 10, "{version:?}");
    }
}

#[test]
fn a_network_of_several_has_a_designated_router() {
    for (version, afi) in ALL {
        let mut net = Net::new(version, afi);
        let lan = link(Kind::Broadcast, &[(1, 10), (2, 10), (3, 10), (4, 10)]);
        build(&mut net, 4, &[lan]);
        net.run(60 * SECOND);
        net.check().unwrap();
        // §9.4: the highest Router IDs, as the priorities are the same.
        let states: Vec<_> = (net.routers.values())
            .map(|o| o.interfaces().next().unwrap().state)
            .collect();
        assert_eq!(states, [Other, Other, Backup, Designated]);
        // §10.4: the others hear each other and no more.
        assert_eq!(net.state(1, 1, 2), Some(State::TwoWay));
        assert_eq!(net.state(1, 1, 3), Some(State::Full));
        assert!(net.same_databases());
        // The Designated Router goes silent: the Backup takes over, and the
        // network goes on.
        net.routers.remove(&4);
        net.links.get_mut(&1).unwrap().ends.retain(|(r, _)| *r != 4);
        net.run(60 * SECOND);
        net.check().unwrap();
        let state = |r: usize| net.routers[&r].interfaces().next().unwrap().state;
        assert_eq!((state(2), state(3)), (Backup, Designated));
        // One that comes back does not take over (§9.4, step 4's hysteresis).
        net.add_router(4, &plain());
        net.links.get_mut(&1).unwrap().ends.push((4, 10));
        let config = net.interface(4, 1, BACKBONE, Kind::Broadcast, 10);
        net.with(4, |o, now, out| o.interface_up(config, now, out));
        net.run(60 * SECOND);
        net.check().unwrap();
        let state = |r: usize| net.routers[&r].interfaces().next().unwrap().state;
        assert_eq!((state(3), state(4)), (Designated, Other));
    }
}

/// §9.1, "Loopback": where there is no link, the address of the router on it is still one of its own.
#[test]
fn without_a_link_there_is_still_an_address() {
    for (version, afi) in ALL {
        for kind in [Kind::PointToPoint, Kind::Broadcast] {
            let mut net = Net::new(version, afi);
            let links = [
                link(Kind::PointToPoint, &[(1, 10), (2, 20)]),
                link(kind, &[(2, 10), (3, 20)]),
            ];
            build(&mut net, 3, &links);
            net.run(50 * SECOND);
            let whole = super::net::network(afi, 2);
            let host = bgpfc_wire::prefix::Prefix::host(super::net::address(afi, 2, 2));
            let cost = |net: &Net, prefix| net.told[&1].get(prefix).map(|p| p.cost);
            assert_eq!([cost(&net, &whole), cost(&net, &host)], [Some(20), None]);
            for has_link in [false, true] {
                let config = InterfaceConfig {
                    has_link,
                    ..net.interface(2, 2, BACKBONE, kind, 10)
                };
                net.with(2, |o, now, out| o.interface_up(config, now, out));
                net.run(80 * SECOND);
                let expected = if has_link {
                    [Some(20), None]
                } else {
                    [None, Some(10)]
                };
                let found = [cost(&net, &whole), cost(&net, &host)];
                assert_eq!(found, expected, "{version:?} {kind:?}");
                assert_eq!(net.state(2, 2, 3).is_some(), has_link);
            }
        }
    }
}

/// §9.5.1: where nothing goes to all, who may lead is greeted as configured, and the others find out
/// by who does.
#[test]
fn a_network_without_broadcasts_has_a_designated_router_too() {
    for (version, afi) in ALL {
        let mut net = Net::new(version, afi);
        // Only 1 and 2 may lead, and the others know of nobody.
        net.change = |c| {
            let us = c.addresses.first().map(|(a, _)| *a);
            let last = |a: std::net::IpAddr| match a {
                std::net::IpAddr::V4(a) => a.octets()[3],
                std::net::IpAddr::V6(a) => a.octets()[15],
            };
            if c.kind == Kind::NonBroadcast {
                let may_lead = us.is_some_and(|a| last(a) <= 2);
                c.priority = may_lead.into();
                for (a, eligible) in &mut c.statics.neighbors {
                    *eligible = last(*a) <= 2;
                }
                if !may_lead {
                    c.statics.neighbors.clear();
                }
            }
        };
        let lan = link(Kind::NonBroadcast, &[(1, 10), (2, 10), (3, 10), (4, 10)]);
        build(&mut net, 4, std::slice::from_ref(&lan));
        net.run(120 * SECOND);
        net.check().unwrap();
        let states: Vec<_> = (net.routers.values())
            .map(|o| o.interfaces().next().unwrap().state)
            .collect();
        assert_eq!(states, [Backup, Designated, Other, Other], "{version:?}");
        // 3 and 4 have nothing to say to each other.
        assert_eq!(net.state(3, 1, 4), None);
        // One that nobody has named is not heard where the names are all that there is.
        let config = net.interface(1, 1, BACKBONE, Kind::NonBroadcast, 10);
        let statics = crate::Statics {
            strict: true,
            neighbors: config.statics.neighbors[..2].to_vec(),
            ..config.statics.clone()
        };
        let config = InterfaceConfig { statics, ..config };
        net.with(1, |o, now, out| {
            o.interface_down(1, now, out);
            o.interface_up(config, now, out);
        });
        net.run(120 * SECOND);
        assert_eq!(net.state(1, 1, 3), None);
        assert_eq!(net.state(1, 1, 2), Some(State::Full));
        // Nor is one that may lead and is not to.
        let mut config = net.interface(1, 1, BACKBONE, Kind::NonBroadcast, 10);
        config.statics.neighbors[1].1 = false;
        net.with(1, |o, now, out| o.interface_up(config, now, out));
        net.run(60 * SECOND);
        assert_eq!(net.state(1, 1, 2), None);
    }
}

/// §12.4.1.4: a link to each, and an address of its own.
#[test]
fn a_network_may_be_a_link_to_each() {
    for (version, afi) in ALL {
        let mut net = Net::new(version, afi);
        let links = [
            link(Kind::PointToMultipoint, &[(1, 10), (2, 20), (3, 30)]),
            link(Kind::PointToPoint, &[(3, 1), (4, 1)]),
        ];
        build(&mut net, 4, &links);
        net.run(30 * SECOND);
        net.check().unwrap();
        let state = |net: &Net, a, b| net.state(a, 1, b);
        assert_eq!(state(&net, 1, 2), Some(State::Full), "{version:?}");
        assert!(net.same_databases());
        let whole = super::net::network(afi, 1);
        assert_eq!(net.told[&4].get(&whole), None);
        let host = bgpfc_wire::prefix::Prefix::host(super::net::address(afi, 1, 1));
        assert_eq!(net.told[&4][&host].cost, 31);
        // One that hears no Hellos any more goes alone.
        net.routers.remove(&2);
        net.links.get_mut(&1).unwrap().ends.retain(|(r, _)| *r != 2);
        net.run(60 * SECOND);
        assert_eq!(
            (state(&net, 1, 2), state(&net, 1, 3)),
            (None, Some(State::Full))
        );
        net.check().unwrap();
    }
}

#[test]
fn a_link_that_dies_without_a_word_is_noticed() {
    for (version, afi) in ALL {
        let mut net = Net::new(version, afi);
        let links = [
            link(Kind::PointToPoint, &[(1, 1), (2, 1)]),
            link(Kind::PointToPoint, &[(2, 5), (3, 5)]),
            link(Kind::PointToPoint, &[(1, 5), (3, 5)]),
        ];
        build(&mut net, 3, &links);
        net.run(20 * SECOND);
        net.check().unwrap();
        net.cut(1, true);
        net.run(45 * SECOND);
        assert_eq!(net.state(1, 1, 2), None);
        // Its network is still there on both sides.
        let routes = &net.told[&3];
        assert_eq!(routes[&super::net::network(afi, 1)].hops.len(), 2);
        net.bring_up(1);
        net.run(20 * SECOND);
        net.check().unwrap();
    }
}

#[test]
fn a_router_that_starts_again_catches_up() {
    // §13.4: what it said before it went is out there with higher numbers.
    for (version, afi) in ALL {
        let mut net = Net::new(version, afi);
        let links = [
            link(Kind::PointToPoint, &[(1, 1), (2, 1)]),
            link(Kind::PointToPoint, &[(2, 1), (3, 1)]),
        ];
        build(&mut net, 3, &links);
        for round in 0..3 {
            net.run(30 * SECOND);
            net.check()
                .unwrap_or_else(|e| panic!("{version:?} round {round}: {e}"));
            assert!(net.same_databases());
            net.routers.remove(&2);
            net.add_router(2, &plain());
            for (l, link) in net.links.clone() {
                for (_, cost) in link.ends.iter().filter(|(r, _)| *r == 2) {
                    let config = net.interface(2, l, BACKBONE, link.kind, *cost);
                    net.with(2, |o, now, out| o.interface_up(config, now, out));
                }
            }
        }
    }
}

#[test]
fn keys_keep_others_out() {
    let key = |id, hash, secret: &str| Key {
        id,
        how: if hash == Hash::Md5 {
            How::Keyed(hash)
        } else {
            How::Hmac(hash)
        },
        secret: secret.as_bytes().to_vec(),
        signs: Key::EVER,
        accepted: Key::EVER,
    };
    for (version, afi) in ALL {
        let mut all = vec![
            Auth::Keys(vec![key(1, Hash::Sha1, "one")]),
            Auth::Keys(vec![key(
                2,
                Hash::Sha256,
                "a longer secret than a digest is, by far",
            )]),
            Auth::Keys(vec![
                key(3, Hash::Sha512, "three"),
                key(1, Hash::Sha1, "one"),
            ]),
        ];
        if version == Version::V2 {
            all.push(Auth::Keys(vec![key(1, Hash::Md5, "sixteen octets..")]));
            all.push(Auth::Password(vec![key(1, Hash::Md5, "password")]));
        }
        for auth in all {
            let mut net = Net::new(version, afi);
            net.auth = auth.clone();
            build(
                &mut net,
                2,
                &[link(Kind::PointToPoint, &[(1, 10), (2, 20)])],
            );
            net.run(20 * SECOND);
            net.check()
                .unwrap_or_else(|e| panic!("{version:?} {auth:?}: {e}"));
            // One without the key is not heard, and is told so.
            net.auth = Auth::Keys(vec![key(1, Hash::Sha1, "two")]);
            let config = net.interface(2, 1, BACKBONE, Kind::PointToPoint, 20);
            net.with(2, |o, now, out| o.interface_up(config, now, out));
            net.run(50 * SECOND);
            assert_eq!(net.state(1, 1, 2), None);
            let dropped = |(r, e): &(usize, Event)| *r == 1 && matches!(e, Event::Dropped { .. });
            assert!(net.events.iter().any(dropped));
        }
    }
}

/// RFC 2328 §D.3: one key follows another without a neighbor lost, and the last is used on when its
/// time is over, which is said once.
#[test]
fn keys_follow_each_other() {
    // The clock of the simulation starts here.
    const START: u64 = 1_700_000_000;
    let key = |id, secret: &[u8], signs, accepted| Key {
        id,
        how: How::Hmac(Hash::Sha1),
        secret: secret.to_vec(),
        signs,
        accepted,
    };
    for (version, afi) in ALL {
        let mut net = Net::new(version, afi);
        net.auth = Auth::Keys(vec![
            key(1, b"one", 0..START + 100, 0..START + 130),
            key(2, b"two", START + 100..START + 200, START + 70..START + 200),
        ]);
        build(
            &mut net,
            2,
            &[link(Kind::PointToPoint, &[(1, 10), (2, 20)])],
        );
        net.run(500 * SECOND);
        net.check().unwrap();
        let fell = |(_, e): &(usize, Event)| {
            matches!(
                e,
                Event::Neighbor {
                    from: State::Full,
                    ..
                } | Event::Dropped { .. }
            )
        };
        assert!(!net.events.iter().any(fell), "{version:?}");
        let expired: Vec<_> = (net.events.iter())
            .filter_map(|(r, e)| match e {
                Event::Expired { id, is_last, .. } if *r == 1 => Some((*id, *is_last)),
                _ => None,
            })
            .collect();
        assert_eq!(expired, [(1, false), (2, true)]);
        // One whose time has not come does not sign, nor is it taken.
        net.auth = Auth::Keys(vec![key(1, b"one", 0..START + 100, 0..START + 130)]);
        let config = net.interface(2, 1, BACKBONE, Kind::PointToPoint, 20);
        net.with(2, |o, now, out| o.interface_up(config, now, out));
        net.run(50 * SECOND);
        assert_eq!(net.state(1, 1, 2), None);
    }
}

#[test]
fn a_stub_router_is_gone_around() {
    // RFC 6987 §2.
    for (version, afi) in ALL {
        let mut net = Net::new(version, afi);
        let links = [
            link(Kind::PointToPoint, &[(1, 1), (2, 1)]),
            link(Kind::PointToPoint, &[(2, 1), (3, 1)]),
            link(Kind::PointToPoint, &[(1, 100), (3, 100)]),
        ];
        build(&mut net, 3, &links);
        net.run(10 * SECOND);
        let to_3 = super::net::loopback(afi, 3);
        assert_eq!(net.told[&1][&to_3].cost, 2);
        let mut config = net.config(2, &plain());
        config.stub_router = true;
        net.with(2, |o, now, out| o.reconfigure(config, now, out));
        net.run(20 * SECOND);
        assert_eq!(net.told[&1][&to_3].cost, 100);
        // It can still be reached itself.
        assert_eq!(net.told[&1][&super::net::loopback(afi, 2)].cost, 1);
        assert_eq!(net.told[&2][&to_3].cost, 65_535);
    }
}

/// §13 step 5 a: a router that has just said something is not heard for a second when it says that
/// it goes, and it is there no longer to say so again.
#[test]
fn a_router_that_stops_is_gone_at_once_whatever_it_said_before() {
    for (version, afi) in ALL {
        for waits in [true, false] {
            let mut net = Net::new(version, afi);
            let links = [
                link(Kind::PointToPoint, &[(1, 1), (2, 1)]),
                link(Kind::PointToPoint, &[(2, 1), (3, 1)]),
            ];
            build(&mut net, 3, &links);
            net.run(30 * SECOND);
            let left = |net: &Net| net.told[&1].contains_key(&super::net::loopback(afi, 2));
            assert!(left(&net) && net.routers[&2].stops_at(net.now).is_none());
            // It has something new to tell of, and stops as it does.
            net.cut(2, false);
            net.run(SECOND / 10);
            let at = net.routers[&2].stops_at(net.now).unwrap();
            assert!(at <= net.now + 2 * SECOND);
            if waits {
                net.run(at - net.now);
            }
            net.with(2, Ospf::stop);
            net.run(SECOND / 100);
            net.routers.remove(&2);
            net.run(10 * SECOND);
            assert_eq!(left(&net), !waits, "{version:?}");
        }
    }
}

#[test]
fn an_lsa_is_told_anew_and_an_old_one_goes() {
    let mut net = Net::new(Version::V2, bgpfc_wire::types::Afi::Ipv4);
    build(
        &mut net,
        2,
        &[link(Kind::PointToPoint, &[(1, 10), (2, 20)])],
    );
    net.run(3 * 3600 * SECOND);
    net.check().unwrap();
    let ospf = &net.routers[&1];
    let theirs = |(_, h, _): &(crate::At, crate::lsa::LsaHeader, &[u8])| h.key.router == rid(2);
    let header = ospf.database(net.now).find(theirs).unwrap().1;
    // §12.4, event 1: every half an hour.
    assert!(
        header.sequence >= crate::lsa::FIRST_SEQUENCE + 5,
        "{header:?}"
    );
    assert!(header.age <= 1810);
    // Nobody refreshes those of a router that is gone, so they age out.
    net.cut(1, false);
    net.routers.remove(&2);
    net.run(3700 * SECOND);
    let left = net.routers[&1].database(net.now).filter(theirs).count();
    assert_eq!(left, 0);
}

/// A network: how many routers, the links with their costs, and what then happens
/// to which of them.
fn networks() -> impl Strategy<Value = (usize, Vec<Link>, Vec<(usize, bool)>)> {
    (3usize..7).prop_flat_map(|n| {
        let one = (
            0usize..5,
            prop::collection::btree_map(1..=n, 1u16..6, 2..=n.min(4)),
        );
        let link = one.prop_map(|(kind, ends)| {
            let mut ends: Vec<_> = ends.into_iter().collect();
            let kind = match kind {
                0 | 1 => Kind::Broadcast,
                2 => Kind::NonBroadcast,
                3 => Kind::PointToMultipoint,
                _ => Kind::PointToPoint,
            };
            if kind == Kind::PointToPoint {
                ends.truncate(2);
            }
            link(kind, &ends)
        });
        let links = prop::collection::vec(link, 2..9);
        let changes = prop::collection::vec((0usize..9, any::<bool>()), 0..4);
        (Just(n), links, changes)
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: if cfg!(miri) { 1 } else { 64 }, failure_persistence: None, ..ProptestConfig::default() })]

    /// Whatever the network, every router has the shortest ways; and again after
    /// links went and came back, and with packets lost all the while.
    #[test]
    fn routes_are_the_shortest_ways(
        (routers, links, changes) in networks(),
        which in 0usize..3,
        loss in prop::option::of(8u64..30),
    ) {
        let (version, afi) = ALL[which];
        let mut net = Net::new(version, afi);
        net.loss = loss;
        build(&mut net, routers, &links);
        let settle = if loss.is_some() { 200 } else { 70 } * SECOND;
        net.run(settle);
        for (l, up) in changes {
            let l = l % links.len() + 1;
            if up {
                net.bring_up(l);
            } else {
                net.cut(l, false);
            }
            net.run(3 * SECOND);
        }
        // The last packets are not lost, or one may be on its way still.
        net.loss = None;
        net.run(settle);
        if let Err(e) = net.check() {
            prop_assert!(false, "{version:?} {afi:?}: {e}");
        }
    }
}
