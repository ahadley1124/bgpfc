//! Virtual links: parts of the backbone, and areas, that are joined through another area.

use std::net::Ipv4Addr;
use std::time::Duration;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::Afi;

use super::net::{ALL, Link, Net, loopback, network};
use super::rid;
use crate::config::BACKBONE;
use crate::neighbor::State;
use crate::{AreaConfig, External, InterfaceConfig, Kind, PathKind, Range, Version};

const SECOND: Duration = Duration::from_secs(1);
const ONE: Ipv4Addr = Ipv4Addr::new(0, 0, 0, 1);
const TWO: Ipv4Addr = Ipv4Addr::new(0, 0, 0, 2);
/// The number of the interface of a router's virtual link.
const VIRTUAL: u32 = 1 << 31;

fn link(kind: Kind, area: Ipv4Addr, ends: &[(usize, u16)]) -> Link {
    Link {
        kind,
        area,
        ends: ends.to_vec(),
        up: true,
    }
}

fn normal(areas: &[Ipv4Addr]) -> Vec<(Ipv4Addr, AreaConfig)> {
    let one = |a: &Ipv4Addr| (*a, AreaConfig::default());
    areas.iter().map(one).collect()
}

/// Have `a` and `b` be joined through area 1.
fn join(net: &mut Net, a: usize, b: usize) {
    for (us, them) in [(a, b), (b, a)] {
        let kind = Kind::Virtual {
            transit: ONE,
            router: rid(them),
        };
        let config = InterfaceConfig {
            index: VIRTUAL,
            has_link: false,
            addresses: Vec::new(),
            mask: 0,
            priority: 0,
            ..net.interface(us, 0, BACKBONE, kind, 0)
        };
        net.with(us, |o, now, out| o.interface_up(config, now, out));
    }
}

fn route(net: &Net, router: usize, prefix: Prefix) -> Option<(PathKind, u32, Vec<u32>)> {
    let path = net.told[&router].get(&prefix)?;
    let hops = path.hops.iter().map(|h| h.interface).collect();
    Some((path.kind, path.cost, hops))
}

fn all() -> impl Iterator<Item = (Version, Afi)> {
    // RFC 5838 §2.8: there are none for IPv4 in version 3.
    ALL.into_iter()
        .filter(|(v, a)| !(*v == Version::V3 && *a == Afi::Ipv4))
}

/// 4 in the backbone with 1; 1, 2 and 3 in area 1; 3 and 5 in area 2, with nothing in the backbone
/// but the virtual link from 1 to 3, which goes through 2.
#[test]
fn an_area_is_joined_to_the_backbone_through_another() {
    use PathKind::{External2, InterArea};
    for (version, afi) in all() {
        for kind in [Kind::PointToPoint, Kind::Broadcast] {
            let mut net = Net::new(version, afi);
            net.add_router(1, &normal(&[BACKBONE, ONE]));
            net.add_router(2, &normal(&[ONE]));
            net.add_router(3, &normal(&[ONE, BACKBONE, TWO]));
            net.add_router(4, &normal(&[BACKBONE]));
            net.add_router(5, &normal(&[TWO]));
            net.connect(1, link(kind, BACKBONE, &[(4, 1), (1, 1)]));
            net.connect(2, link(kind, ONE, &[(1, 10), (2, 10)]));
            net.connect(3, link(kind, ONE, &[(2, 10), (3, 10)]));
            net.connect(4, link(kind, TWO, &[(3, 5), (5, 5)]));
            net.run(60 * SECOND);
            let to = |r| loopback(afi, r);
            assert_eq!(route(&net, 4, to(5)), None);
            join(&mut net, 1, 3);
            net.run(60 * SECOND);
            let what = format!("{version:?} {kind:?}");
            let ours = net.routers[&1].interfaces();
            let ours = ours.last().unwrap();
            assert_eq!(ours.neighbors[&rid(3)].state, State::Full, "{what}");
            assert_eq!(ours.config.cost, 20);
            assert!(
                [1, 2, 3]
                    .iter()
                    .all(|r| net.routers[r].is_transit_area(ONE))
            );
            assert_eq!(
                route(&net, 4, to(5)),
                Some((InterArea, 26, vec![1])),
                "{what}"
            );
            assert_eq!(route(&net, 5, to(4)), Some((InterArea, 26, vec![4])));
            // The routers of the area in between know the way too.
            assert_eq!(route(&net, 2, to(5)), Some((InterArea, 15, vec![3])));
            assert_eq!(route(&net, 1, to(5)), Some((InterArea, 25, vec![2])));
            // What is outside goes through the area, not over the link, and its router's place
            // over it.
            let prefix = super::p(if afi == Afi::Ipv4 {
                "203.0.113.0/24"
            } else {
                "2001:db8:aaaa::/48"
            });
            let external = External {
                type_2: true,
                metric: 7,
                tag: 0,
                forward: None,
            };
            net.with(5, |o, now, out| {
                o.set_external(prefix, Some(external), now);
                o.settle(now, out);
            });
            net.run(20 * SECOND);
            assert_eq!(
                route(&net, 4, prefix),
                Some((External2, 26, vec![1])),
                "{what}"
            );
            // It goes with the way through the area, at once, and comes back with it.
            net.cut(3, false);
            net.run(20 * SECOND);
            assert_eq!(route(&net, 4, to(5)), None, "{what}");
            assert!(
                net.routers[&1]
                    .interfaces()
                    .last()
                    .unwrap()
                    .neighbors
                    .is_empty()
            );
            assert!(!net.routers[&2].is_transit_area(ONE));
            net.bring_up(3);
            net.run(80 * SECOND);
            assert_eq!(
                route(&net, 4, to(5)),
                Some((InterArea, 26, vec![1])),
                "{what}"
            );
        }
    }
}

/// §16.3, Figure 17: with the backbone in two parts and a shorter way out of the area than by the
/// other end of the virtual link, that one is gone.
#[test]
fn a_shorter_way_out_of_the_area_is_used() {
    for (version, afi) in all() {
        let mut net = Net::new(version, afi);
        let range = Range {
            prefix: super::p(if afi == Afi::Ipv4 {
                "172.16.0.0/16"
            } else {
                "2001:db8::/36"
            }),
            advertise: true,
        };
        let condensed = AreaConfig {
            ranges: vec![range],
            ..AreaConfig::default()
        };
        for r in [1, 4, 5] {
            net.add_router(
                r,
                &[(ONE, AreaConfig::default()), (BACKBONE, condensed.clone())],
            );
        }
        for r in [2, 3] {
            net.add_router(r, &normal(&[ONE]));
        }
        for (l, a, b) in [(1, 1, 2), (2, 2, 4), (3, 1, 3), (4, 3, 5)] {
            net.connect(l, link(Kind::PointToPoint, ONE, &[(a, 1), (b, 1)]));
        }
        // The left end of the backbone, and N1 at the right one.
        net.connect(5, link(Kind::Passive, BACKBONE, &[(1, 1)]));
        net.connect(6, link(Kind::Broadcast, BACKBONE, &[(4, 100), (5, 20)]));
        join(&mut net, 1, 4);
        net.run(120 * SECOND);
        // Not 102 by 4, whose network it is as well: "Router RT1 will also forward Network N1
        // traffic towards RT5". The ranges of the backbone do not hide it (§12.4.3).
        let n1 = network(afi, 6);
        let found = route(&net, 1, n1);
        assert_eq!(
            found,
            Some((PathKind::IntraArea, 22, vec![3])),
            "{version:?}"
        );
        assert_eq!(route(&net, 3, n1).map(|r| r.1), Some(21));
    }
}
