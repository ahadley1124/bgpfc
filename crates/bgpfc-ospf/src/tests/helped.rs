//! A router that starts again with the help of its neighbors (RFC 3623 §3).

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use super::net::{ALL, Link, Net, address, loopback, plain};
use super::rid;
use crate::body::GraceBody;
use crate::config::BACKBONE;
use crate::interface::InterfaceState;
use crate::lsa::{FIRST_SEQUENCE, LsType, Lsa, LsaHeader, LsaKey, MAX_AGE};
use crate::{At, Config, Event, Kind, Restart, Version};

const SECOND: Duration = Duration::from_secs(1);

/// 1 and 3, each with a link to 2 of this kind, and a longer way around.
fn build(net: &mut Net, kind: Kind) {
    for r in 1..=3 {
        net.add_router(r, &plain());
    }
    let link = |kind, a, b, cost| Link {
        kind,
        area: BACKBONE,
        ends: vec![(a, cost), (b, cost)],
        up: true,
    };
    net.connect(1, link(kind, 1, 2, 10));
    net.connect(2, link(kind, 2, 3, 10));
    net.connect(3, link(Kind::PointToPoint, 1, 3, 100));
    net.run(60 * SECOND);
}

/// Have 2 tell both others that it starts again, or that it has done so.
fn announce(net: &mut Net, period: u32, is_back: bool) {
    let (version, afi) = (net.version, net.afi);
    for index in [1u32, 2] {
        let own = address(afi, usize::try_from(index).unwrap(), 2);
        net.with(2, |o, now, out| {
            let (kind, id) = match version {
                Version::V2 => (LsType::OPAQUE_LINK, 3 << 24),
                Version::V3 => (LsType::GRACE, index),
            };
            let key = LsaKey::new(kind, id, rid(2));
            let body = GraceBody {
                period,
                reason: 1,
                address: match own {
                    IpAddr::V4(a) if version == Version::V2 => Some(a),
                    _ => None,
                },
            };
            let header = LsaHeader {
                age: if is_back { MAX_AGE } else { 0 },
                options: 2,
                key,
                sequence: FIRST_SEQUENCE + i32::from(is_back),
                checksum: 0,
                len: 0,
            };
            let lsa = Lsa::build(version, header, &body.write());
            let header = lsa.header(version);
            o.install(At::Link(index), lsa, now);
            o.flood(At::Link(index), key, &header, None, now);
            o.send_flood(now, out);
        });
    }
    net.run(SECOND);
}

/// What 1 pays to get to 2 and to 3.
fn costs(net: &Net) -> [Option<u32>; 2] {
    let cost = |r| net.told[&1].get(&loopback(net.afi, r)).map(|p| p.cost);
    [cost(2), cost(3)]
}

fn whys(net: &Net) -> Vec<&'static str> {
    let all = net.events.iter().filter_map(|(r, e)| match e {
        Event::Helped { why, .. } if *r == 1 => Some(*why),
        _ => None,
    });
    all.collect()
}

#[test]
fn a_router_that_starts_again_is_still_there() {
    for (version, afi) in ALL {
        for kind in [Kind::PointToPoint, Kind::Broadcast, Kind::PointToMultipoint] {
            let mut net = Net::new(version, afi);
            build(&mut net, kind);
            assert_eq!(costs(&net), [Some(10), Some(20)]);
            announce(&mut net, 100, false);
            net.routers.remove(&2);
            // Long after the dead interval.
            net.run(80 * SECOND);
            let what = format!("{version:?} {kind:?}");
            assert_eq!(costs(&net), [Some(10), Some(20)], "{what}");
            let i = net.routers[&3].interfaces().next().unwrap();
            assert!(i.neighbors[&rid(2)].is_adjacent(), "{what}");
            if kind == Kind::Broadcast {
                // 3 has the greater Router ID, and 2 does with 1: it still leads there.
                let i = net.routers[&1].interfaces().next().unwrap();
                assert_eq!(i.state, InterfaceState::Backup, "{what}");
            }
            assert_eq!(whys(&net), Vec::<&str>::new());
            // It has not come back in time.
            net.run(40 * SECOND);
            assert_eq!(costs(&net), [None, Some(100)], "{what}");
            assert_eq!(whys(&net), ["grace period over"]);
        }
    }
}

#[test]
fn help_ends_when_it_is_no_good_any_more() {
    for (version, afi) in ALL {
        // It says that it is back.
        let mut net = Net::new(version, afi);
        build(&mut net, Kind::PointToPoint);
        announce(&mut net, 1000, false);
        net.run(20 * SECOND);
        announce(&mut net, 1000, true);
        assert_eq!(whys(&net), ["it is back"], "{version:?}");
        net.run(60 * SECOND);
        assert_eq!(costs(&net), [Some(10), Some(20)]);

        // Something changed that it would have to know of (§3.2, event 3), here at 3.
        let mut net = Net::new(version, afi);
        build(&mut net, Kind::PointToPoint);
        announce(&mut net, 1000, false);
        net.routers.remove(&2);
        net.run(60 * SECOND);
        assert_eq!(costs(&net), [Some(10), Some(20)]);
        let config = net.interface(3, 7, BACKBONE, Kind::Passive, 1);
        net.with(3, |o, now, out| o.interface_up(config, now, out));
        net.run(20 * SECOND);
        assert_eq!(costs(&net), [None, Some(100)], "{version:?}");
        assert_eq!(whys(&net), ["topology changed"]);
    }
}

#[test]
fn not_everybody_is_helped() {
    for (version, afi) in ALL {
        // Who does not help, and one whose time is over before it began.
        for (restart, period) in [(Restart::None, 100), (Restart::Helps, 0)] {
            let mut net = Net::new(version, afi);
            build(&mut net, Kind::PointToPoint);
            for r in [1, 3] {
                net.with(r, |o, now, out| {
                    let config = Config {
                        restart,
                        ..o.config().clone()
                    };
                    o.reconfigure(config, now, out);
                });
            }
            net.run(10 * SECOND);
            announce(&mut net, period, false);
            net.routers.remove(&2);
            net.run(60 * SECOND);
            assert_eq!(costs(&net), [None, Some(100)], "{version:?} {restart:?}");
        }
    }
}

#[test]
fn a_grace_lsa_is_laid_out_as_in_the_figures() {
    // RFC 3623 §A, with a TLV of an unknown type in between.
    let octets = [
        0, 1, 0, 4, 0, 0, 0, 120, 0, 9, 0, 1, 5, 0, 0, 0, 0, 2, 0, 1, 1, 0, 0, 0, 0, 3, 0, 4, 192,
        0, 2, 1,
    ];
    let body = GraceBody {
        period: 120,
        reason: 1,
        address: Some(Ipv4Addr::new(192, 0, 2, 1)),
    };
    assert_eq!(GraceBody::read(&octets), Ok(body));
    assert_eq!(GraceBody::read(&body.write()), Ok(body));
    for bad in [&octets[8..], &octets[..30], &[0, 1, 0, 2, 0, 1, 0, 0]] {
        assert!(GraceBody::read(bad).is_err(), "{bad:?}");
    }
}
