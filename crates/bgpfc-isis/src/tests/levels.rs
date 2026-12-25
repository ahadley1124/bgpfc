//! Areas: what level 1 knows of level 2, and the other way round.

use super::net::{Net, SECOND, link, loopbacks, networks};
use super::system;
use crate::{Config, External, Kind, Leak, Levels, PathKind};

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
