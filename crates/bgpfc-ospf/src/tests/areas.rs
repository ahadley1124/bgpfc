//! Several areas, and routes from outside.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::Afi;

use super::net::{ALL, Link, Net, address, loopback, network};
use super::{p, rid};
use crate::config::BACKBONE;
use crate::neighbor::State;
use crate::{
    AreaConfig, AreaKind, Config, Event, External, ExternalRange, Kind, Manner, Nssa, PathKind,
    Range, Role, Stub, Stubnet,
};

const SECOND: Duration = Duration::from_secs(1);
const ONE: Ipv4Addr = Ipv4Addr::new(0, 0, 0, 1);

fn point_to_point(area: Ipv4Addr, a: usize, b: usize, cost: u16) -> Link {
    Link {
        kind: Kind::PointToPoint,
        area,
        ends: vec![(a, cost), (b, cost)],
        up: true,
    }
}

/// 1 and 2 in area 1, 2 and 3 in the backbone, all at a cost of 10; with a second
/// border router, 4, at a cost of 15 on both sides.
fn build(net: &mut Net, one: &AreaConfig) {
    let backbone = || (BACKBONE, AreaConfig::default());
    let inside = || (ONE, one.clone());
    net.add_router(1, &[inside()]);
    net.add_router(2, &[backbone(), inside()]);
    net.add_router(3, &[backbone()]);
    net.add_router(4, &[backbone(), inside()]);
    net.connect(1, point_to_point(ONE, 1, 2, 10));
    net.connect(2, point_to_point(BACKBONE, 2, 3, 10));
    net.connect(3, point_to_point(ONE, 1, 4, 15));
    net.connect(4, point_to_point(BACKBONE, 4, 3, 15));
    net.run(30 * SECOND);
}

fn route(net: &Net, router: usize, prefix: Prefix) -> Option<(PathKind, u32, usize)> {
    let path = net.told[&router].get(&prefix)?;
    Some((path.kind, path.cost, path.hops.len()))
}

fn of(kind: AreaKind) -> AreaConfig {
    AreaConfig {
        kind,
        ..AreaConfig::default()
    }
}

fn nssa(summaries: bool) -> Nssa {
    let default = External {
        type_2: true,
        metric: 5,
        tag: 0,
        forward: None,
    };
    Nssa {
        stub: Stub {
            summaries,
            default_cost: 5,
        },
        default: Some(default),
        always_translates: false,
        stability: 0,
    }
}

fn everything(afi: Afi) -> Prefix {
    p(if afi == Afi::Ipv4 {
        "0.0.0.0/0"
    } else {
        "::/0"
    })
}

fn outside(afi: Afi) -> Prefix {
    let v4 = "203.0.113.0/24";
    p(if afi == Afi::Ipv4 {
        v4
    } else {
        "2001:db8:aaaa::/48"
    })
}

const EXTERNAL: External = External {
    type_2: true,
    metric: 7,
    tag: 42,
    forward: None,
};

#[test]
fn areas_reach_each_other_by_their_border_routers() {
    use PathKind::{InterArea, IntraArea};
    for (version, afi) in ALL {
        let mut net = Net::new(version, afi);
        build(&mut net, &AreaConfig::default());
        let to = |r| loopback(afi, r);
        assert_eq!(
            route(&net, 1, to(3)),
            Some((InterArea, 20, 1)),
            "{version:?}"
        );
        assert_eq!(route(&net, 3, to(1)), Some((InterArea, 20, 1)));
        assert_eq!(route(&net, 1, to(4)), Some((InterArea, 15, 1)));
        assert_eq!(route(&net, 3, to(4)), Some((IntraArea, 15, 1)));
        // Area 1 does not see the links of the backbone, and the other way around.
        assert!(net.routers[&1].areas.keys().eq(&[ONE]));
        // The border router with the better way goes.
        net.cut(2, false);
        net.run(20 * SECOND);
        assert_eq!(route(&net, 1, to(3)), Some((InterArea, 30, 1)));
        // §16.2: 2 has only the backbone to believe in, and is cut off from it.
        assert_eq!(route(&net, 2, to(3)), None);
    }
}

#[test]
fn what_is_lost_is_sent_again_in_every_area() {
    // The router-LSAs of a border router have the same key in both.
    for (version, afi) in ALL {
        for loss in 2..12 {
            let mut net = Net::new(version, afi);
            net.loss = Some(loss);
            build(&mut net, &AreaConfig::default());
            net.run(200 * SECOND);
            net.loss = None;
            net.run(60 * SECOND);
            for (from, to) in [(1, 3), (3, 1)] {
                let found = route(&net, from, loopback(afi, to));
                assert_eq!(
                    found,
                    Some((PathKind::InterArea, 20, 1)),
                    "{version:?} {loss}"
                );
            }
        }
    }
}

#[test]
fn a_route_that_comes_and_goes_at_once_is_gone() {
    // A neighbor takes no other instance within a second (§13 step 5 a), and may have the
    // first yet to acknowledge, which has the sequence number of the one that flushes it.
    for (version, afi) in ALL {
        for wait in [1, 100, 400, 600, 900, 1100] {
            let mut net = Net::new(version, afi);
            build(&mut net, &AreaConfig::default());
            for external in [Some(EXTERNAL), None] {
                net.with(3, |o, now, out| {
                    o.set_external(outside(afi), external, now);
                    o.settle(now, out);
                });
                net.run(Duration::from_millis(wait));
            }
            net.run(30 * SECOND);
            assert_eq!(route(&net, 1, outside(afi)), None, "{version:?} {wait}");
            assert!(net.routers.values().all(|o| o.external.0.is_empty()));
        }
    }
}

#[test]
fn a_range_goes_out_as_one() {
    for (version, afi) in ALL {
        let range = p(if afi == Afi::Ipv4 {
            "172.16.0.0/16"
        } else {
            "2001:db8::/36"
        });
        for advertise in [true, false] {
            let mut net = Net::new(version, afi);
            let area = AreaConfig {
                kind: AreaKind::Normal,
                ranges: vec![Range {
                    prefix: range,
                    advertise,
                }],
                ..AreaConfig::default()
            };
            build(&mut net, &area);
            // §12.4.3: at the largest cost of what is in it: link 3 by way of 2 is
            // 10 + 15, and by way of 4 15, with link 1 at 25.
            let expected = advertise.then_some((PathKind::InterArea, 35, 1));
            assert_eq!(route(&net, 3, range), expected, "{version:?}");
            assert_eq!(route(&net, 3, network(afi, 1)), None);
            // What is in no range goes by itself.
            assert_eq!(route(&net, 3, loopback(afi, 1)).map(|r| r.1), Some(20));
        }
    }
}

/// What `stubnet` of BIRD has a router tell of, and keep to itself.
#[test]
fn networks_are_told_of_as_the_operator_says() {
    for (version, afi) in ALL {
        let (whole, other) = match afi {
            Afi::Ipv4 => ("172.16.0.0/16", "10.77.0.0/16"),
            _ => ("2001:db8::/36", "2001:db8:77::/48"),
        };
        let stubnet = |prefix: &str, cost, covers_all| Stubnet {
            prefix: p(prefix),
            cost,
            covers_all,
        };
        let net_of = |l| network(afi, l);
        let alone = Stubnet {
            prefix: net_of(5),
            ..stubnet(whole, None, false)
        };
        for (stubnets, expected) in [
            (vec![], [Some(20), Some(20), None, None]),
            // One of our own, and the others as they are.
            (
                vec![stubnet(other, Some(3), false)],
                [Some(20), Some(20), None, Some(13)],
            ),
            (vec![alone], [None, Some(20), None, None]),
            // A network that covers others does so if it is told to.
            (
                vec![stubnet(whole, Some(4), false)],
                [Some(20), Some(20), Some(14), None],
            ),
            (
                vec![stubnet(whole, Some(4), true)],
                [None, None, Some(14), None],
            ),
            (vec![stubnet(whole, None, true)], [None; 4]),
            // One that is both is told of.
            (
                vec![
                    alone,
                    Stubnet {
                        cost: Some(6),
                        ..alone
                    },
                ],
                [Some(16), Some(20), None, None],
            ),
        ] {
            let mut net = Net::new(version, afi);
            let area = AreaConfig {
                stubnets,
                ..AreaConfig::default()
            };
            net.add_router(1, &[(BACKBONE, AreaConfig::default())]);
            net.add_router(2, &[(BACKBONE, area)]);
            net.connect(1, point_to_point(BACKBONE, 1, 2, 10));
            for l in [5, 6] {
                let link = net.interface(2, l, BACKBONE, Kind::Passive, 10);
                net.with(2, |o, now, out| o.interface_up(link, now, out));
            }
            net.run(20 * SECOND);
            let cost = |prefix| net.told[&1].get(&prefix).map(|p| p.cost);
            let found = [net_of(5), net_of(6), p(whole), p(other)].map(cost);
            assert_eq!(found, expected, "{version:?}");
        }
    }
}

/// A router between two areas with none in the backbone is a border router or not, as the
/// configuration has it (RFC 3509 §2.1).
#[test]
fn a_router_without_the_backbone_may_lead_from_area_to_area() {
    const TWO: Ipv4Addr = Ipv4Addr::new(0, 0, 0, 2);
    for (version, afi) in ALL {
        for manner in [Manner::Bird, Manner::Rfc] {
            let mut net = Net::new(version, afi);
            let area = |id| (id, AreaConfig::default());
            net.add_router(1, &[area(ONE)]);
            net.add_router(2, &[area(ONE), area(TWO)]);
            net.add_router(3, &[area(TWO)]);
            net.with(2, |o, now, out| {
                let mut config = o.config().clone();
                config.areas.insert(BACKBONE, AreaConfig::default());
                config.manner = manner;
                o.reconfigure(config, now, out);
            });
            net.connect(1, point_to_point(ONE, 1, 2, 10));
            net.connect(2, point_to_point(TWO, 2, 3, 10));
            net.run(30 * SECOND);
            let leads = manner == Manner::Bird;
            assert_eq!(net.routers[&2].is_border(), leads);
            let across = leads.then_some((PathKind::InterArea, 20, 1));
            assert_eq!(route(&net, 1, loopback(afi, 3)), across, "{version:?}");
            assert_eq!(route(&net, 3, loopback(afi, 1)), across);
        }
    }
}

#[test]
fn what_is_outside_is_known_everywhere() {
    use PathKind::{External1, External2};
    for (version, afi) in ALL {
        let mut net = Net::new(version, afi);
        build(&mut net, &AreaConfig::default());
        net.with(3, |o, now, out| {
            o.set_external(outside(afi), Some(EXTERNAL), now);
            o.settle(now, out);
        });
        net.run(20 * SECOND);
        // §2.3: a metric of type 2 is above any cost inside.
        assert_eq!(route(&net, 1, outside(afi)), Some((External2, 20, 1)));
        let path = &net.told[&1][&outside(afi)];
        assert_eq!((path.external, path.tag, path.router), (7, 42, rid(3)));
        // Another router has it at the same metric, and is nearer; and then with one
        // of type 1, which is always better.
        net.with(4, |o, now, out| {
            o.set_external(outside(afi), Some(EXTERNAL), now);
            o.settle(now, out);
        });
        net.run(20 * SECOND);
        assert_eq!(route(&net, 1, outside(afi)), Some((External2, 15, 1)));
        let first = External {
            type_2: false,
            metric: 100,
            tag: 0,
            forward: None,
        };
        net.with(3, |o, now, out| {
            o.set_external(outside(afi), Some(first), now);
            o.settle(now, out);
        });
        net.run(20 * SECOND);
        assert_eq!(route(&net, 1, outside(afi)), Some((External1, 120, 1)));
        for r in [3, 4] {
            net.with(r, |o, now, out| {
                o.set_external(outside(afi), None, now);
                o.settle(now, out);
            });
        }
        net.run(20 * SECOND);
        assert_eq!(route(&net, 1, outside(afi)), None);
        // Nothing is left of them (§14.1).
        assert!(net.routers.values().all(|o| o.external.0.is_empty()));
    }
}

#[test]
fn prefixes_with_one_address_have_numbers_of_their_own() {
    // RFC 2328 §E.
    let (version, afi) = ALL[0];
    let mut net = Net::new(version, afi);
    build(&mut net, &AreaConfig::default());
    let all = [
        "10.8.0.0/16",
        "10.8.0.0/8",
        "10.8.0.0/24",
        "10.8.0.0/32",
        "10.8.0.0/13",
    ];
    let all: Vec<Prefix> = all
        .into_iter()
        .map(p)
        .filter(|p| p.addr().to_string() == "10.8.0.0")
        .collect();
    assert_eq!(all.len(), 4);
    let all_there = |net: &Net, all: &[Prefix]| {
        for prefix in all {
            assert!(route(net, 1, *prefix).is_some(), "{prefix}");
        }
        assert_eq!(net.routers[&1].external.0.len(), all.len());
    };
    for n in 0..all.len() {
        net.with(3, |o, now, out| {
            o.set_external(all[n], Some(EXTERNAL), now);
            o.settle(now, out);
        });
        net.run(20 * SECOND);
        all_there(&net, &all[..=n]);
    }
    for n in 0..all.len() {
        net.with(3, |o, now, out| {
            o.set_external(all[n], None, now);
            o.settle(now, out);
        });
        net.run(20 * SECOND);
        all_there(&net, &all[n + 1..]);
    }
}

#[test]
fn a_stub_area_has_a_default_route() {
    // §3.6, §12.4.3.1.
    for (version, afi) in ALL {
        for summaries in [true, false] {
            let mut net = Net::new(version, afi);
            let stub = Stub {
                summaries,
                default_cost: 5,
            };
            build(&mut net, &of(AreaKind::Stub(stub)));
            net.with(3, |o, now, out| {
                o.set_external(outside(afi), Some(EXTERNAL), now);
                o.settle(now, out);
            });
            net.run(20 * SECOND);
            assert_eq!(route(&net, 1, outside(afi)), None);
            assert!(net.routers[&1].external.0.is_empty());
            let default = route(&net, 1, everything(afi));
            assert_eq!(default, Some((PathKind::InterArea, 15, 1)));
            let to_3 = route(&net, 1, loopback(afi, 3));
            assert_eq!(to_3.is_some(), summaries, "{version:?}");
            assert_eq!(route(&net, 3, loopback(afi, 1)).map(|r| r.1), Some(20));
        }
    }
}

#[test]
fn a_not_so_stubby_area_has_an_outside_of_its_own() {
    // RFC 3101.
    for (version, afi) in ALL {
        for summaries in [true, false] {
            let mut net = Net::new(version, afi);
            build(&mut net, &of(AreaKind::Nssa(nssa(summaries))));
            net.with(1, |o, now, out| {
                o.set_external(outside(afi), Some(EXTERNAL), now);
                o.settle(now, out);
            });
            net.run(20 * SECOND);
            // §3.2: told on by the border router with the higher Router ID, with the
            // address of 1 to go to, so that traffic takes the better way.
            let path = &net.told[&3][&outside(afi)];
            assert_eq!(
                (path.kind, path.cost, path.router),
                (PathKind::External2, 20, rid(4))
            );
            assert_eq!((path.external, path.tag), (7, 42));
            assert_eq!(net.routers[&3].external.0.len(), 1, "{version:?}");
            // §2.7: the default route into the area is an external one, or of the
            // area where nothing else goes in.
            let kind = route(&net, 1, everything(afi)).map(|r| r.0);
            let expected = if summaries {
                PathKind::External2
            } else {
                PathKind::InterArea
            };
            assert_eq!(kind, Some(expected));
            // Which the border routers do not take from each other (§2.5 step 3).
            assert_eq!(route(&net, 2, everything(afi)), None);
            // The other takes over where the translator cannot be reached over the backbone
            // (§3.1: "as ASBRs over the AS's transit topology"), though it is there in the area,
            // and has nobody to tell.
            net.cut(4, false);
            net.run(20 * SECOND);
            assert_eq!(net.told[&3][&outside(afi)].router, rid(2));
            assert!([2, 4].iter().all(|r| net.routers[r].translates(ONE)));
            net.cut(3, false);
            net.run(20 * SECOND);
            assert_eq!(net.told[&3][&outside(afi)].router, rid(2));
            net.with(1, |o, now, out| {
                o.set_external(outside(afi), None, now);
                o.settle(now, out);
            });
            net.run(20 * SECOND);
            assert_eq!(route(&net, 3, outside(afi)), None);
        }
    }
}

/// RFC 3101 §3.2 step 3, with its own examples: the prefixes of a range go out as one, of type 2 and
/// at one more than the highest metric if any is of type 2, and otherwise at the highest cost.
#[test]
fn external_routes_of_an_area_go_out_as_one() {
    use PathKind::{External1, External2};
    for (version, afi) in ALL {
        let all = match afi {
            Afi::Ipv4 => ["10.0.0.0/8", "10.1.0.0/24", "10.2.0.0/24", "10.3.0.0/24"],
            _ => ["fc00::/8", "fc01::/32", "fc02::/32", "fc03::/32"],
        };
        let [whole, first, second, third] = all.map(p);
        let range = |prefix, advertise| ExternalRange {
            prefix,
            advertise,
            tag: 77,
        };
        let told = |type_2, metric| External {
            type_2,
            metric,
            tag: 5,
            forward: None,
        };
        for (ranges, last, expected) in [
            // 1 is 15 from the translator, and 15 from there to 3 come on top.
            (
                vec![range(whole, true)],
                told(true, 5),
                Some((External2, 6)),
            ),
            (
                vec![range(whole, true)],
                told(false, 5),
                Some((External1, 26)),
            ),
            (vec![range(whole, false)], told(true, 5), None),
            // The most specific one counts.
            (
                vec![range(whole, true), range(third, false)],
                told(true, 5),
                Some((External1, 26)),
            ),
        ] {
            let mut net = Net::new(version, afi);
            let area = AreaConfig {
                externals: ranges,
                ..of(AreaKind::Nssa(nssa(true)))
            };
            build(&mut net, &area);
            net.with(1, |o, now, out| {
                o.set_external(first, Some(told(false, 10)), now);
                o.set_external(second, Some(told(false, 11)), now);
                o.set_external(third, Some(last), now);
                o.settle(now, out);
            });
            net.run(20 * SECOND);
            let found = net.told[&3].get(&whole).map(|p| {
                assert_eq!((p.tag, p.router), (77, rid(4)));
                let metric = if p.kind == External2 {
                    p.external
                } else {
                    p.cost - 15
                };
                (p.kind, metric)
            });
            assert_eq!(found, expected, "{version:?}");
            for one in [first, second, third] {
                assert_eq!(route(&net, 3, one), None);
            }
            // The area knows each.
            assert!(route(&net, 2, second).is_some());
            net.with(1, |o, now, out| {
                for prefix in [first, second, third] {
                    o.set_external(prefix, None, now);
                }
                o.settle(now, out);
            });
            net.run(20 * SECOND);
            assert_eq!(route(&net, 3, whole), None);
        }
    }
}

/// RFC 3101 §3.1: a border router may always translate, whoever else there is, and one that is
/// not needed any more goes on for a while.
#[test]
fn who_translates_can_be_said_and_does_not_change_at_once() {
    for (version, afi) in ALL {
        let mut net = Net::new(version, afi);
        let kind = |always_translates| {
            AreaKind::Nssa(Nssa {
                always_translates,
                stability: 40,
                ..nssa(true)
            })
        };
        build(&mut net, &of(kind(false)));
        net.with(1, |o, now, out| {
            o.set_external(outside(afi), Some(EXTERNAL), now);
            o.settle(now, out);
        });
        let translate = |net: &Net| [2, 4].map(|r| net.routers[&r].translates(ONE));
        net.run(60 * SECOND);
        // Who is there alone for a moment is one, but no longer.
        assert_eq!(translate(&net), [false, true], "{version:?}");
        // The other one always does, so that this one has to do so no longer.
        net.with(2, |o, now, out| {
            let mut config = o.config().clone();
            config.areas.insert(ONE, of(kind(true)));
            o.reconfigure(config, now, out);
        });
        net.run(30 * SECOND);
        assert_eq!(translate(&net), [true, true]);
        assert_eq!(net.routers[&3].external.0.len(), 2);
        net.run(30 * SECOND);
        assert_eq!(translate(&net), [true, false]);
        assert_eq!(net.told[&3][&outside(afi)].router, rid(2));
        // It was no new start for anybody.
        let lost = |(_, e): &(usize, Event)| {
            matches!(
                e,
                Event::Neighbor {
                    from: State::Full,
                    ..
                }
            )
        };
        assert!(!net.events.iter().any(lost));
    }
}

/// RFC 4577 §4.2.5.1: what a provider's edge tells a site of is not taken by another edge, and by
/// anybody else.
#[test]
fn an_edge_of_a_vpn_takes_nothing_from_another() {
    for (version, afi) in ALL {
        // A backbone, and a not-so-stubby area with the edges.
        for kind in [AreaKind::Normal, AreaKind::Nssa(nssa(true))] {
            let mut net = Net::new(version, afi);
            build(&mut net, &of(kind));
            for r in [1, 4] {
                net.with(r, |o, now, out| {
                    let config = Config {
                        role: Role::ProviderEdge,
                        ..o.config().clone()
                    };
                    o.reconfigure(config, now, out);
                });
            }
            net.with(1, |o, now, out| {
                o.set_external(outside(afi), Some(EXTERNAL), now);
                o.settle(now, out);
            });
            net.run(30 * SECOND);
            let knows = |r: usize| route(&net, r, outside(afi)).is_some();
            assert_eq!([2, 4].map(knows), [true, false], "{version:?}");
            // In an area it goes no further, as an edge is the one that would translate it.
            assert_eq!(knows(3), kind == AreaKind::Normal);
        }
    }
}

/// The default route of a not-so-stubby area that has the prefixes of others is one from outside
/// if there is one at all, of the type and with the metric that the operator says.
#[test]
fn the_default_route_of_an_area_is_as_the_operator_says() {
    for (version, afi) in ALL {
        for (default, expected) in [
            (None, None),
            (Some((false, 7)), Some((PathKind::External1, 17, 0))),
            (Some((true, 9)), Some((PathKind::External2, 10, 9))),
        ] {
            let mut net = Net::new(version, afi);
            let default = default.map(|(type_2, metric)| External {
                type_2,
                metric,
                tag: 0,
                forward: None,
            });
            build(
                &mut net,
                &of(AreaKind::Nssa(Nssa {
                    default,
                    ..nssa(true)
                })),
            );
            let path = net.told[&1].get(&everything(afi));
            let found = path.map(|p| (p.kind, p.cost, p.external));
            assert_eq!(found, expected, "{version:?}");
        }
    }
}

/// A border router that tells only the backbone of its own external routes, and one that has
/// a not-so-stubby area alone.
#[test]
fn an_area_may_be_spared_external_routes_of_its_border_router() {
    for (version, afi) in ALL {
        let mut net = Net::new(version, afi);
        build(&mut net, &of(AreaKind::Nssa(nssa(true))));
        net.with(2, |o, now, out| {
            let config = o.config().clone();
            let quiet = Config {
                manner: Manner::Bird,
                ..config
            };
            o.reconfigure(quiet, now, out);
            o.set_external(outside(afi), Some(EXTERNAL), now);
            o.settle(now, out);
        });
        net.run(20 * SECOND);
        assert_eq!(route(&net, 1, outside(afi)), None);
        assert_eq!(net.told[&3][&outside(afi)].router, rid(2));
    }
}

/// RFC 2328 §12.4.4.1: with a forwarding address others go to that router themselves, and it
/// does not go by whoever told of it.
#[test]
fn others_go_to_a_forwarding_address_themselves() {
    for (version, afi) in ALL {
        let mut net = Net::new(version, afi);
        build(&mut net, &AreaConfig::default());
        // 3 has the route through 4, which is on its link.
        let through = External {
            forward: Some(address(afi, 4, 4)),
            ..EXTERNAL
        };
        net.with(3, |o, now, out| {
            o.set_external(outside(afi), Some(through), now);
            o.settle(now, out);
        });
        net.run(20 * SECOND);
        // Not by 2 and 3, which is 20 to 3 and then the link to 4.
        let path = &net.told[&1][&outside(afi)];
        assert_eq!((path.router, path.cost), (rid(3), 30), "{version:?}");
        assert_eq!(path.hops, net.told[&1][&loopback(afi, 4)].hops);
        assert_eq!(route(&net, 4, outside(afi)), None);
    }
}

/// Routes from outside that two routers tell of alike are used together, or one of them.
#[test]
fn external_routes_alike_are_merged_or_not() {
    for merge in [true, false] {
        for (version, afi) in ALL {
            let mut net = Net::new(version, afi);
            for r in 1..=3 {
                net.add_router(r, &[(BACKBONE, AreaConfig::default())]);
            }
            net.connect(1, point_to_point(BACKBONE, 1, 2, 10));
            net.connect(2, point_to_point(BACKBONE, 1, 3, 10));
            net.with(1, |o, now, out| {
                let config = Config {
                    merge_externals: merge,
                    ..o.config().clone()
                };
                o.reconfigure(config, now, out);
            });
            net.run(30 * SECOND);
            for r in [2, 3] {
                net.with(r, |o, now, out| {
                    o.set_external(outside(afi), Some(EXTERNAL), now);
                    o.settle(now, out);
                });
            }
            net.run(20 * SECOND);
            let path = &net.told[&1][&outside(afi)];
            if merge {
                assert_eq!(path.hops.len(), 2, "{version:?}");
            } else {
                assert_eq!((path.hops.len(), path.router), (1, rid(3)), "{version:?}");
            }
        }
    }
}

/// RFC 2328 §16.4.1: of the ways to who tells of a route from outside, one inside an area that is not
/// the backbone counts more than a shorter one, but as RFC 1583 had it.
#[test]
fn the_way_to_outside_is_that_of_an_area_or_the_shortest() {
    for (version, afi) in ALL {
        for (rfc1583, one_router, cost, by) in [
            (false, true, 30, 2),
            (true, true, 10, 1),
            (false, false, 30, 2),
            (true, false, 10, 1),
        ] {
            let mut net = Net::new(version, afi);
            let both = [
                (BACKBONE, AreaConfig::default()),
                (ONE, AreaConfig::default()),
            ];
            for r in 1..=3 {
                net.add_router(r, &both);
            }
            // 2 is there both ways, or 3 is one of the two.
            let other = if one_router { 2 } else { 3 };
            net.connect(1, point_to_point(BACKBONE, 1, other, 10));
            net.connect(2, point_to_point(ONE, 1, 2, 30));
            net.with(1, |o, now, out| {
                let config = Config {
                    rfc1583,
                    ..o.config().clone()
                };
                o.reconfigure(config, now, out);
            });
            for r in [2, other] {
                net.with(r, |o, now, out| {
                    o.set_external(outside(afi), Some(EXTERNAL), now);
                    o.settle(now, out);
                });
            }
            net.run(30 * SECOND);
            let path = &net.told[&1][&outside(afi)];
            let hops: Vec<u32> = path.hops.iter().map(|h| h.interface).collect();
            assert_eq!((path.cost, hops), (cost, vec![by]), "{version:?} {rfc1583}");
        }
    }
}

/// §16.8: ways that cost the same are used together if they are in one area; else those of the area
/// with the greatest ID are.
#[test]
fn ways_that_cost_the_same_are_in_one_area() {
    for (version, afi) in ALL {
        let mut net = Net::new(version, afi);
        build(&mut net, &AreaConfig::default());
        let host = loopback(afi, 9);
        for (r, area) in [(1, ONE), (3, BACKBONE)] {
            let config = crate::InterfaceConfig {
                addresses: vec![(host.addr(), host.prefix_len())],
                ..net.interface(r, 7, area, Kind::Passive, 10)
            };
            net.with(r, |o, now, out| o.interface_up(config, now, out));
        }
        net.run(20 * SECOND);
        let path = &net.told[&2][&host];
        assert_eq!((path.cost, path.area), (10, ONE), "{version:?}");
        let on: Vec<u32> = path.hops.iter().map(|h| h.interface).collect();
        assert_eq!(on, [1], "{version:?}");
    }
}

/// RFC 5882 §10.1.2: a neighbor that BFD finds gone is so at once, and no other.
#[test]
fn a_neighbor_that_bfd_has_lost_is_gone_at_once() {
    for (version, afi) in ALL {
        let mut net = Net::new(version, afi);
        build(&mut net, &AreaConfig::default());
        let of = |net: &Net, r: usize| -> Vec<(u32, IpAddr)> {
            let all = net.routers[&r].interfaces();
            all.flat_map(|i| i.neighbors.values().map(|n| (i.config.index, n.address)))
                .collect()
        };
        let before = of(&net, 1);
        assert_eq!(before.len(), 2);
        // No Hello comes through any more, and the links stay up.
        net.cut(1, true);
        let (index, address) = before[0];
        let unknown = IpAddr::from([203, 0, 113, 9]);
        net.with(1, |o, now, out| {
            o.neighbor_lost(index, unknown, now, out);
            assert_eq!(o.interfaces().flat_map(|i| i.neighbors.values()).count(), 2);
            o.neighbor_lost(index, address, now, out);
        });
        assert_eq!(of(&net, 1), before[1..]);
        net.run(6 * SECOND);
        // By the other border router, long before the dead interval is over.
        assert_eq!(route(&net, 1, loopback(afi, 3)).map(|r| r.1), Some(30));
    }
}
