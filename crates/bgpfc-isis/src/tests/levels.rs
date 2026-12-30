//! Areas: what level 1 knows of level 2, and the other way round.

use bgpfc_wire::prefix::Prefix;

use super::net::{Net, SECOND, link, loopbacks, lsp, networks, of, tells};
use super::system;
use crate::auth::Auth;
use crate::tlv::{Reach, STANDARD};
use crate::{Config, External, Kind, Leak, Level, Levels, PathKind};

/// 1 - 2 = 3 - 4, with 1 and 2 in one area, 3 and 4 in another, and level 2 between.
fn build(net: &mut Net) {
    net.add_router(1, "49.0001", Levels::ONE);
    net.add_router(2, "49.0001", Levels::BOTH);
    net.add_router(3, "49.0002", Levels::BOTH);
    net.add_router(4, "49.0002", Levels::ONE);
    net.connect(1, link(Kind::PointToPoint, &[(1, 10), (2, 10)]));
    net.connect(2, link(Kind::PointToPoint, &[(2, 7), (3, 7)]));
    net.connect(3, link(Kind::Broadcast, &[(3, 10), (4, 10)]));
}

fn everything() -> [bgpfc_wire::prefix::Prefix; 2] {
    ["0.0.0.0/0", "::/0"].map(|p| p.parse().unwrap())
}

#[test]
fn an_area_knows_itself_and_the_way_out() {
    for multi_topology in [false, true] {
        let mut net = Net::new();
        net.multi_topology = multi_topology;
        build(&mut net);
        net.run(30 * SECOND);
        for family in [0, 1] {
            // Level 2 knows all of both, by the routers that are of it.
            assert_eq!(
                net.cost(3, loopbacks(1)[family]),
                Some((PathKind::Level2, 17))
            );
            assert_eq!(
                net.cost(3, loopbacks(4)[family]),
                Some((PathKind::Level1, 10))
            );
            // Level 1 has its own area, and the nearest router that leads out of it.
            assert_eq!(
                net.cost(1, loopbacks(2)[family]),
                Some((PathKind::Level1, 10))
            );
            assert_eq!(net.cost(1, loopbacks(4)[family]), None);
            assert_eq!(
                net.cost(1, everything()[family]),
                Some((PathKind::Attached, 10))
            );
            // The router that leads out has no use for that.
            assert_eq!(net.cost(2, everything()[family]), None);
        }
        // No way to another area, and no way out.
        net.cut(2, false);
        net.run(15 * SECOND);
        assert!(everything().iter().all(|p| net.cost(1, *p).is_none()));
        net.bring_up(2);
        net.run(15 * SECOND);
        assert!(everything().iter().all(|p| net.cost(1, *p).is_some()));
    }
}

#[test]
fn level_1_is_told_of_what_the_operator_wants() {
    let mut net = Net::new();
    build(&mut net);
    net.run(30 * SECOND);
    let config = net.config(2, "49.0001", Levels::BOTH);
    let leak = |leak| Config {
        leak,
        ..config.clone()
    };
    let hosts = vec![
        ("172.16.0.0/12".parse().unwrap(), 32, 32),
        ("2001:db8::/32".parse().unwrap(), 128, 128),
    ];
    net.with(2, |i, now, out| {
        i.reconfigure(leak(Leak::Only(hosts)), now, out);
    });
    net.run(15 * SECOND);
    for family in [0, 1] {
        assert_eq!(
            net.cost(1, loopbacks(4)[family]),
            Some((PathKind::Level1Down, 27))
        );
        assert_eq!(net.cost(1, networks(3)[family]), None);
    }
    net.with(2, |i, now, out| i.reconfigure(leak(Leak::All), now, out));
    net.run(15 * SECOND);
    assert!(
        networks(3)
            .iter()
            .all(|p| net.cost(1, *p) == Some((PathKind::Level1Down, 27)))
    );
    // RFC 5305 §4.1: what came down does not go up again: a second router of both levels
    // in the area has it from level 2, and tells level 2 nothing.
    net.add_router(5, "49.0001", Levels::BOTH);
    net.connect(4, link(Kind::PointToPoint, &[(1, 1), (5, 1)]));
    net.connect(5, link(Kind::PointToPoint, &[(3, 100), (5, 100)]));
    net.run(20 * SECOND);
    assert_eq!(net.cost(5, loopbacks(4)[0]), Some((PathKind::Level2, 110)));
    let told: Vec<_> = (net.routers[&5].database(net.now))
        .filter(|(l, h, _)| *l == crate::Level::Two && h.entry.id.node.system == system(5))
        .flat_map(|(_, _, tlvs)| tlvs.prefixes_v4().collect::<Vec<_>>())
        .collect();
    assert!(told.iter().all(|r| !r.down && r.prefix != loopbacks(4)[0]));
    net.with(2, |i, now, out| i.reconfigure(leak(Leak::None), now, out));
    net.run(15 * SECOND);
    assert!(loopbacks(4).iter().all(|p| net.cost(1, *p).is_none()));
}

#[test]
fn routes_from_outside_go_to_the_highest_level() {
    let mut net = Net::new();
    build(&mut net);
    net.run(30 * SECOND);
    let [x, y] = ["203.0.113.0/24", "198.51.100.0/24"].map(|p| p.parse().unwrap());
    let external = Some(External { metric: 5, tag: 42 });
    net.with(3, |i, now, _| i.set_external(x, external, now));
    net.with(1, |i, now, _| i.set_external(y, external, now));
    net.run(15 * SECOND);
    assert_eq!(net.cost(2, x), Some((PathKind::Level2, 12)));
    assert_eq!((net.cost(1, x), net.cost(4, x)), (None, None));
    // One of level 1 is told on (RFC 5302 §3.1).
    assert_eq!(net.cost(2, y), Some((PathKind::Level1, 15)));
    assert_eq!(net.cost(3, y), Some((PathKind::Level2, 22)));
    let tags: Vec<u32> = net.routers[&2]
        .database(net.now)
        .flat_map(|(_, _, t)| {
            t.prefixes_v4()
                .filter(|r| r.prefix == x)
                .map(|r| r.tag)
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(tags, [42]);
    net.with(3, |i, now, _| i.set_external(x, None, now));
    net.run(15 * SECOND);
    assert_eq!(net.cost(2, x), None);
}

#[test]
fn level_1_is_of_one_area_and_level_2_of_all() {
    let mut net = Net::new();
    net.add_router(1, "49.0001", Levels::ONE);
    net.add_router(2, "49.0002", Levels::ONE);
    net.add_router(3, "49.0001", Levels::TWO);
    net.add_router(4, "49.0002", Levels::BOTH);
    net.connect(1, link(Kind::PointToPoint, &[(1, 1), (2, 1)]));
    net.connect(2, link(Kind::Broadcast, &[(1, 1), (2, 1), (3, 1), (4, 1)]));
    net.connect(3, link(Kind::PointToPoint, &[(3, 1), (4, 1)]));
    net.connect(4, link(Kind::PointToPoint, &[(1, 1), (3, 1)]));
    net.run(30 * SECOND);
    let up = |a, l, b| net.state(a, l, b).is_some();
    assert_eq!(
        (up(1, 1, 2), up(1, 2, 2), up(1, 2, 3)),
        (false, false, false)
    );
    assert!(up(2, 2, 4) && up(3, 2, 4) && up(3, 3, 4));
    assert!(!up(1, 4, 3));
    let said = |why| {
        net.events
            .iter()
            .any(|(_, e)| matches!(e, crate::Event::Dropped { why: w, .. } if *w == why))
    };
    assert!(said(crate::Drop::Area) && said(crate::Drop::Level));
}

/// What the speakers of the tests below tell of, one of each family.
fn told() -> [Prefix; 2] {
    ["203.0.113.0/24", "2001:db8:ffff::/48"].map(|p| p.parse().unwrap())
}

/// Router 1 with 2 and 3 beside it, which are then taken away, so that all that they say
/// from then on is what a test has them say. Their neighbor holds them for 30 seconds: a
/// test has less than 25 from here.
fn speakers(levels: Levels, leak: Leak) -> Net {
    let mut net = Net::new();
    for router in 1..=3 {
        net.add_router(router, "49.0001", levels);
    }
    net.connect(1, link(Kind::PointToPoint, &[(1, 1), (2, 1)]));
    net.connect(2, link(Kind::PointToPoint, &[(1, 1), (3, 1)]));
    let config = Config {
        leak,
        ..net.config(1, "49.0001", levels)
    };
    net.with(1, |i, now, out| i.reconfigure(config, now, out));
    net.run(5 * SECOND);
    net.routers.remove(&2);
    net.routers.remove(&3);
    net
}

/// Have `router` tell of both prefixes, in an LSP that it never had itself.
fn say(
    net: &mut Net,
    level: Level,
    router: usize,
    sequence: u32,
    (metric, down, external): (u32, bool, bool),
) {
    let tlvs: Vec<u8> = told()
        .into_iter()
        .flat_map(|prefix| {
            tells(Reach {
                prefix,
                metric,
                down,
                external,
                tag: 0,
            })
        })
        .collect();
    let packet = lsp(&Auth::None, level, of(router, 9), (sequence, 1000), &tlvs);
    // Router 2 is on link 1, and router 3 on link 2.
    net.send(router, u32::try_from(router - 1).unwrap(), &packet);
}

/// Time enough to work the routes out again: the back-off may wait 5 seconds (RFC 8405 §5).
fn settle(net: &mut Net) {
    net.run(6 * SECOND);
}

/// What router 1 has for `prefix`: the kind, the cost, and the interfaces of the hops.
fn route(net: &Net, prefix: Prefix) -> Option<(PathKind, u32, Vec<u32>)> {
    let path = net.routers[&1].table().get(&prefix)?;
    let interfaces = path.hops.iter().map(|h| h.interface).collect();
    Some((path.kind, path.cost, interfaces))
}

/// What router 1 itself says of `prefix` at `level`.
fn says(net: &Net, level: Level, prefix: Prefix) -> Option<Reach> {
    let ours = (net.routers[&1].database(net.now)).filter(|(l, h, _)| {
        *l == level && h.entry.id.node.system == system(1) && h.entry.lifetime != 0
    });
    let mut all = ours.flat_map(|(_, _, tlvs)| {
        let v6 = tlvs.prefixes_v6(STANDARD);
        tlvs.prefixes_v4().chain(v6).collect::<Vec<_>>()
    });
    all.find(|r| r.prefix == prefix)
}

#[test]
fn the_bit_is_ignored_in_level_2() {
    let mut net = speakers(Levels::TWO, Leak::None);
    say(&mut net, Level::Two, 3, 1, (20, false, false));
    // What router 2 says in turn, marked, and what router 1 then has: RFC 7775 §3.1.
    let steps = [
        ((10, true, false), 11, vec![1]),
        ((20, true, false), 21, vec![1, 2]),
        ((30, true, false), 21, vec![2]),
        // RFC 7775 §3.4: from outside or not is all one.
        ((20, true, true), 21, vec![1, 2]),
    ];
    for (sequence, (said, cost, hops)) in (1..).zip(steps) {
        say(&mut net, Level::Two, 2, sequence, said);
        settle(&mut net);
        for prefix in told() {
            assert_eq!(
                route(&net, prefix),
                Some((PathKind::Level2, cost, hops.clone())),
                "{prefix}, when router 2 says {said:?}"
            );
        }
    }
}

#[test]
fn the_kind_goes_before_the_cost() {
    let mut net = speakers(Levels::BOTH, Leak::None);
    let cost = |net: &Net, prefix| route(net, prefix).map(|(kind, cost, _)| (kind, cost));

    say(&mut net, Level::One, 2, 1, (1, true, false));
    settle(&mut net);
    // Its LSP of level 2 is there to be looked into.
    assert!(says(&net, Level::Two, loopbacks(1)[0]).is_some());
    for prefix in told() {
        assert_eq!(
            cost(&net, prefix),
            Some((PathKind::Level1Down, 2)),
            "{prefix}"
        );
        // RFC 5305 §4.1: what came down does not go up again.
        assert_eq!(says(&net, Level::Two, prefix), None, "{prefix}");
    }

    say(&mut net, Level::Two, 3, 1, (1000, true, false));
    settle(&mut net);
    for prefix in told() {
        assert_eq!(
            cost(&net, prefix),
            Some((PathKind::Level2, 1001)),
            "{prefix}"
        );
    }

    say(&mut net, Level::One, 3, 1, (5000, false, false));
    settle(&mut net);
    for prefix in told() {
        assert_eq!(
            cost(&net, prefix),
            Some((PathKind::Level1, 5001)),
            "{prefix}"
        );
        let up = says(&net, Level::Two, prefix).map(|r| (r.metric, r.down));
        assert_eq!(up, Some((5001, false)), "{prefix}");
    }
}

#[test]
fn a_marked_prefix_of_level_2_goes_down_marked() {
    let mut net = speakers(Levels::BOTH, Leak::All);
    say(&mut net, Level::Two, 2, 1, (10, true, false));
    settle(&mut net);
    for prefix in told() {
        // RFC 5305 §4.1: "MUST be set to 1" at a lower level.
        let down = says(&net, Level::One, prefix).map(|r| (r.metric, r.down));
        assert_eq!(down, Some((11, true)), "{prefix}");
    }
}
