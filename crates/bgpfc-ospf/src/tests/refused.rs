//! What comes in on a link and is not as it should be.

use std::net::IpAddr;

use bgpfc_wire::types::Afi;
use proptest::prelude::*;

use super::net::{ALL, Link, Net, plain};
use super::rid;
use crate::config::BACKBONE;
use crate::packet::{Body, Header, Hello, Options, encode};
use crate::{Drop, Event, Kind, Version};

#[test]
fn what_is_not_for_us_is_dropped() {
    let mut net = Net::new(Version::V2, Afi::Ipv4);
    net.add_router(1, &plain());
    let link = Link {
        kind: Kind::Broadcast,
        area: BACKBONE,
        ends: vec![(1, 10)],
        up: true,
    };
    net.connect(1, link);
    let from: IpAddr = [172, 16, 1, 2].into();
    let hello = |change: fn(&mut Hello, &mut Header)| {
        let mut hello = Hello {
            mask: 24,
            interface: 0,
            interval: 10,
            options: Options::EXTERNAL,
            priority: 1,
            dead: 40,
            designated: [0; 4].into(),
            backup: [0; 4].into(),
            heard: vec![],
        };
        let mut header = Header {
            version: Version::V2,
            kind: 1,
            router: rid(2),
            area: BACKBONE,
            instance: 0,
        };
        change(&mut hello, &mut header);
        let mut packet = encode(header, &Body::Hello(hello));
        crate::auth::Auth::None.sign(Version::V2, &mut packet, ([0; 4].into(), 0), 1);
        packet
    };
    let good = hello(|_, _| {});
    let mut torn = good.clone();
    torn[40] ^= 1;
    let mut other_version = good.clone();
    other_version[0] = 3;
    let far: IpAddr = [192, 0, 2, 2].into();
    for (from, packet, why) in [
        (from, hello(|h, _| h.mask = 25), Drop::Network),
        (from, hello(|h, _| h.interval = 5), Drop::HelloInterval),
        (from, hello(|h, _| h.dead = 41), Drop::DeadInterval),
        (from, hello(|h, _| h.options = Options(0)), Drop::AreaKind),
        (from, hello(|h, _| h.options = Options(10)), Drop::AreaKind),
        (from, hello(|_, x| x.area = rid(1)), Drop::Area),
        (from, hello(|_, x| x.router = rid(1)), Drop::SameRouter),
        (far, good.clone(), Drop::Network),
        (from, torn, Drop::Checksum),
        (from, other_version, Drop::Malformed),
        (from, good[..30].to_vec(), Drop::Malformed),
        (from, vec![], Drop::Malformed),
    ] {
        net.events.clear();
        net.with(1, |o, now, out| {
            o.receive(1, (from, [224, 0, 0, 5].into()), &packet, now, out);
        });
        let expected = Event::Dropped {
            interface: 1,
            from,
            why,
        };
        assert_eq!(net.events, [(1, expected)]);
        assert_eq!(net.state(1, 1, 2), None);
    }
    // One of another instance is for somebody else, and nothing to speak of (RFC 6549 §3).
    net.events.clear();
    let other = hello(|_, x| x.instance = 3);
    assert_eq!(other[14..16], [3, 0]);
    for (packet, is_there) in [(other, false), (good, true)] {
        net.with(1, |o, now, out| {
            o.receive(1, (from, [224, 0, 0, 5].into()), &packet, now, out);
        });
        assert_eq!(net.state(1, 1, 2).is_some(), is_there);
        let is_drop = |(_, e): &(usize, Event)| matches!(e, Event::Dropped { .. });
        assert!(!net.events.iter().any(is_drop));
    }
}

/// A router that says the same from another address of its, which is in no network of ours, as BIRD
/// does from each on a link of two, is where it was.
#[test]
fn a_router_that_speaks_from_two_addresses_is_one() {
    let (version, afi) = ALL[0];
    let mut net = Net::new(version, afi);
    for r in 1..=2 {
        net.add_router(r, &plain());
    }
    let link = Link {
        kind: Kind::PointToPoint,
        area: BACKBONE,
        ends: vec![(1, 10), (2, 10)],
        up: true,
    };
    net.connect(1, link);
    net.run(std::time::Duration::from_secs(20));
    let hello = Hello {
        mask: 0,
        interface: 0,
        interval: 10,
        options: Options::EXTERNAL,
        priority: 1,
        dead: 40,
        designated: [0; 4].into(),
        backup: [0; 4].into(),
        heard: vec![],
    };
    let header = Header {
        version,
        kind: 1,
        router: rid(2),
        area: BACKBONE,
        instance: 0,
    };
    let mut packet = encode(header, &Body::Hello(hello));
    let from: IpAddr = [192, 0, 2, 7].into();
    crate::auth::Auth::None.sign(version, &mut packet, (from, 0), 1);
    net.with(1, |o, now, out| {
        o.receive(1, (from, [224, 0, 0, 5].into()), &packet, now, out);
    });
    assert_eq!(net.state(1, 1, 2), Some(crate::neighbor::State::Full));
}

proptest! {
    #![proptest_config(ProptestConfig { cases: if cfg!(miri) { 8 } else { 512 }, failure_persistence: None, ..ProptestConfig::default() })]

    /// Nothing that comes in on a link makes the engine panic, authentic or not, and
    /// a network that hears it goes on.
    #[test]
    fn no_packet_breaks_a_router(
        which in 0usize..3,
        packets in prop::collection::vec((1u8..7, prop::collection::vec(any::<u8>(), 0..120)), 1..12),
    ) {
        let (version, afi) = ALL[which];
        let mut net = Net::new(version, afi);
        for r in 1..=2 {
            net.add_router(r, &plain());
        }
        let ends = vec![(1, 10), (2, 10)];
        net.connect(1, Link { kind: Kind::PointToPoint, area: BACKBONE, ends, up: true });
        net.run(std::time::Duration::from_secs(1));
        let from = match version {
            Version::V2 => super::net::address(afi, 1, 2),
            Version::V3 => super::link_local(2, 1),
        };
        for (kind, rest) in packets {
            let instance = net.routers[&1].interfaces().next().unwrap().config.instance;
            let header = Header { version, kind, router: rid(2), area: BACKBONE, instance };
            let mut packet = encode(header, &Body::Ack(vec![]));
            packet[1] = kind;
            packet.extend(&rest);
            let len = u16::try_from(packet.len()).unwrap();
            packet[2..4].copy_from_slice(&len.to_be_bytes());
            crate::auth::Auth::None.sign(version, &mut packet, (from, 0), 1);
            net.with(1, |o, now, out| {
                o.receive(1, (from, crate::engine::ALL_ROUTERS_V4.into()), &packet, now, out);
            });
        }
        net.run(std::time::Duration::from_secs(120));
        prop_assert_eq!(net.state(1, 1, 2), Some(crate::neighbor::State::Full));
        prop_assert!(net.told[&1].contains_key(&super::net::loopback(afi, 2)));
    }
}
